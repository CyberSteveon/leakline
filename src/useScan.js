import { useEffect, useRef, useState } from 'react'
import { scanClient, waitForResult } from './scanClient.js'

const initialState = {
  scanState: 'idle',
  progress: null,
  result: null,
  scanError: '',
}

// Aborting a session clears its timer immediately, even during unmount.
function waitForPoll(signal) {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve()
      return
    }
    const finish = () => {
      clearTimeout(timer)
      signal.removeEventListener('abort', finish)
      resolve()
    }
    const timer = setTimeout(finish, 400)
    signal.addEventListener('abort', finish, { once: true })
  })
}

function unsubscribe(session) {
  try {
    session.unlisten?.()
  } catch {
    console.warn('Unable to remove the scan progress listener.')
  } finally {
    session.unlisten = null
  }
}

// Cleanup is idempotent on both sides of IPC. Never include raw IPC errors or
// paths in diagnostics, including when there is no mounted UI to show an error.
async function abandon(session) {
  if (session.id == null || session.released || session.abandoning) {
    return
  }
  session.abandoning = true
  try {
    await session.client.abandon(session.id)
    session.released = true
  } catch {
    console.warn(
      'Unable to release an abandoned scan. Restart Leakline if scan capacity is exhausted.',
    )
  } finally {
    session.abandoning = false
  }
}

export function useScan(client = scanClient) {
  const [state, setState] = useState(initialState)
  const activeSession = useRef(null)

  useEffect(
    () => () => {
      const session = activeSession.current
      activeSession.current = null
      if (session) {
        session.controller.abort()
        unsubscribe(session)
        void abandon(session)
      }
    },
    [],
  )

  const setScanError = (scanError) =>
    setState((previous) => ({ ...previous, scanError }))

  async function startScan(targetPath) {
    if (!targetPath.trim() || activeSession.current) {
      return
    }
    const session = {
      id: null,
      client,
      controller: new AbortController(),
      unlisten: null,
      released: false,
      abandoning: false,
    }
    activeSession.current = session
    const isCurrent = () => activeSession.current === session
    let reportRetrieved = false
    setState({ ...initialState, scanState: 'starting' })
    try {
      session.unlisten = await client.subscribe((payload) => {
        if (isCurrent() && payload.scanId === session.id) {
          setState((previous) => ({ ...previous, progress: payload }))
        }
      })
      if (!isCurrent()) {
        return
      }
      const started = await client.start(targetPath)
      session.id = started.scanId
      // A start response may arrive after unmount. Finally still abandons it.
      if (!isCurrent()) {
        return
      }
      setState((previous) => ({ ...previous, scanState: 'running' }))
      const result = await waitForResult(
        session.id,
        client.result,
        () => waitForPoll(session.controller.signal),
        isCurrent,
      )
      if (!isCurrent()) {
        return
      }
      reportRetrieved = true
      setState((previous) => ({ ...previous, result, scanState: 'completed' }))
      try {
        await client.dismiss(session.id)
        session.released = true
      } catch {
        // Keep the displayed report even when releasing its backend copy fails.
        if (isCurrent()) {
          setScanError(
            'Scan finished, but its backend copy could not be released. Retrying cleanup.',
          )
        }
      }
    } catch (error) {
      if (isCurrent()) {
        setState((previous) => ({
          ...previous,
          scanState: 'error',
          scanError:
            session.id == null
              ? error?.message || 'Could not start scan.'
              : 'Scan result unavailable. No conclusion is available.',
        }))
      }
    } finally {
      session.controller.abort()
      unsubscribe(session)
      await abandon(session)
      if (isCurrent()) {
        if (reportRetrieved && session.released) {
          setScanError('')
        }
        activeSession.current = null
      }
    }
  }

  async function cancelScan() {
    const session = activeSession.current
    if (session?.id == null) {
      return
    }
    setState((previous) => ({ ...previous, scanState: 'cancelling' }))
    try {
      await session.client.cancel(session.id)
    } catch (error) {
      if (
        activeSession.current === session &&
        error?.code !== 'scan_not_active'
      ) {
        setScanError(
          'Cancellation was not acknowledged. Waiting for the scan result.',
        )
      }
    }
  }

  return {
    ...state,
    busy: ['starting', 'running', 'cancelling'].includes(state.scanState),
    startScan,
    cancelScan,
    setScanError,
  }
}
