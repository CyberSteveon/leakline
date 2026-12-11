import { act, renderHook } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useScan } from '../useScan.js'

function deferred() {
  let resolve
  let reject
  const promise = new Promise((yes, no) => {
    resolve = yes
    reject = no
  })
  return { promise, resolve, reject }
}

function fakeClient() {
  return {
    start: vi.fn().mockResolvedValue({ scanId: 7 }),
    subscribe: vi.fn().mockResolvedValue(vi.fn()),
    result: vi.fn().mockResolvedValue({ scanId: 7, status: 'completed' }),
    cancel: vi.fn().mockResolvedValue(undefined),
    dismiss: vi.fn().mockResolvedValue(undefined),
    abandon: vi.fn().mockResolvedValue(undefined),
  }
}

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('scan session ownership', () => {
  it('releases a completed report while retaining the UI copy', async () => {
    const client = fakeClient()
    const { result } = renderHook(() => useScan(client))
    await act(async () => {
      await result.current.startScan('/fixture')
    })
    expect(result.current.result).toEqual({ scanId: 7, status: 'completed' })
    expect(result.current.scanState).toBe('completed')
    expect(client.dismiss).toHaveBeenCalledWith(7)
    expect(client.abandon).not.toHaveBeenCalled()
  })

  it('unsubscribes a late listener without starting work after unmount', async () => {
    const subscription = deferred()
    const unlisten = vi.fn()
    const client = fakeClient()
    client.subscribe.mockReturnValue(subscription.promise)
    const { result, unmount } = renderHook(() => useScan(client))
    let scan
    act(() => {
      scan = result.current.startScan('/fixture')
    })
    unmount()
    await act(async () => {
      subscription.resolve(unlisten)
      await scan
    })
    expect(unlisten).toHaveBeenCalledTimes(1)
    expect(client.start).not.toHaveBeenCalled()
    expect(client.abandon).not.toHaveBeenCalled()
  })

  it('abandons a scan whose start response arrives after unmount', async () => {
    const started = deferred()
    const client = fakeClient()
    client.start.mockReturnValue(started.promise)
    const { result, unmount } = renderHook(() => useScan(client))
    let scan
    await act(async () => {
      scan = result.current.startScan('/fixture')
    })
    expect(client.start).toHaveBeenCalledTimes(1)
    unmount()
    await act(async () => {
      started.resolve({ scanId: 7 })
      await scan
    })
    expect(client.abandon).toHaveBeenCalledExactlyOnceWith(7)
    expect(client.result).not.toHaveBeenCalled()
  })

  it('clears polling and abandons an active job when unmounted', async () => {
    vi.useFakeTimers()
    const unlisten = vi.fn()
    const client = fakeClient()
    client.subscribe.mockResolvedValue(unlisten)
    client.result.mockRejectedValue({ code: 'scan_running' })
    const { result, unmount } = renderHook(() => useScan(client))
    let scan
    await act(async () => {
      scan = result.current.startScan('/fixture')
    })
    expect(vi.getTimerCount()).toBe(1)
    unmount()
    await act(async () => {
      await scan
    })
    expect(vi.getTimerCount()).toBe(0)
    expect(client.result).toHaveBeenCalledTimes(1)
    expect(client.abandon).toHaveBeenCalledExactlyOnceWith(7)
    expect(unlisten).toHaveBeenCalledTimes(1)
  })

  it('ignores an in-flight result after unmount and does not retain it', async () => {
    const report = deferred()
    const client = fakeClient()
    client.result.mockReturnValue(report.promise)
    const { result, unmount } = renderHook(() => useScan(client))
    let scan
    await act(async () => {
      scan = result.current.startScan('/fixture')
    })
    unmount()
    await act(async () => {
      report.resolve({ scanId: 7, status: 'completed' })
      await scan
    })
    expect(client.abandon).toHaveBeenCalledExactlyOnceWith(7)
    expect(client.dismiss).not.toHaveBeenCalled()
    expect(result.current.result).toBeNull()
  })

  it('cleans up on transport failure and can start another scan', async () => {
    const client = fakeClient()
    client.result.mockRejectedValueOnce(
      new Error('synthetic private diagnostic'),
    )
    const { result } = renderHook(() => useScan(client))
    await act(async () => {
      await result.current.startScan('/fixture')
    })
    expect(client.abandon).toHaveBeenCalledWith(7)
    expect(result.current.scanError).toBe(
      'Scan result unavailable. No conclusion is available.',
    )
    expect(result.current.result).toBeNull()
    await act(async () => {
      await result.current.startScan('/fixture')
    })
    expect(result.current.scanState).toBe('completed')
  })

  it('keeps a completed report if dismissal fails and retries through abandonment', async () => {
    const client = fakeClient()
    client.dismiss.mockRejectedValue(new Error('synthetic private diagnostic'))
    const { result } = renderHook(() => useScan(client))
    await act(async () => {
      await result.current.startScan('/fixture')
    })
    expect(result.current.scanState).toBe('completed')
    expect(result.current.result.status).toBe('completed')
    expect(client.abandon).toHaveBeenCalledExactlyOnceWith(7)
    expect(result.current.scanError).toBe('')
  })

  it('reports a cleanup failure without exposing its transport diagnostic', async () => {
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const client = fakeClient()
    client.dismiss.mockRejectedValue(new Error('synthetic private diagnostic'))
    client.abandon.mockRejectedValue(new Error('synthetic private diagnostic'))
    const { result } = renderHook(() => useScan(client))
    await act(async () => {
      await result.current.startScan('/fixture')
    })
    expect(result.current.result.status).toBe('completed')
    expect(result.current.scanError).toContain('could not be released')
    expect(warning).toHaveBeenCalledExactlyOnceWith(
      'Unable to release an abandoned scan. Restart Leakline if scan capacity is exhausted.',
    )
    expect(result.current.scanError).not.toContain(
      'synthetic private diagnostic',
    )
  })

  it('prevents overlapping starts and waits for a real result after cancellation', async () => {
    const report = deferred()
    const client = fakeClient()
    client.result.mockReturnValue(report.promise)
    client.cancel.mockRejectedValue({ code: 'scan_not_active' })
    const { result } = renderHook(() => useScan(client))
    let scan
    await act(async () => {
      scan = result.current.startScan('/fixture')
      await result.current.startScan('/other')
    })
    await act(async () => {
      await result.current.cancelScan()
    })
    expect(client.start).toHaveBeenCalledTimes(1)
    expect(result.current.scanState).toBe('cancelling')
    expect(result.current.result).toBeNull()
    expect(result.current.scanError).toBe('')
    await act(async () => {
      report.resolve({ scanId: 7, status: 'cancelled' })
      await scan
    })
    expect(result.current.result.status).toBe('cancelled')
    expect(client.dismiss).toHaveBeenCalledWith(7)
    expect(client.abandon).not.toHaveBeenCalled()
  })

  it('listener cleanup failure cannot prevent backend cleanup', async () => {
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const client = fakeClient()
    const unlisten = vi.fn(() => {
      throw new Error('synthetic private diagnostic')
    })
    client.subscribe.mockResolvedValue(unlisten)
    client.result.mockRejectedValue(new Error('transport failed'))
    const { result } = renderHook(() => useScan(client))
    await act(async () => {
      await result.current.startScan('/fixture')
    })
    expect(client.abandon).toHaveBeenCalledWith(7)
    expect(warning).toHaveBeenCalledExactlyOnceWith(
      'Unable to remove the scan progress listener.',
    )
  })
})
