import { beforeEach, expect, it, vi } from 'vitest'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { open } from '@tauri-apps/plugin-dialog'
import { scanClient } from '../scanClient.js'
import contract from '../../tests/fixtures/scan-contract.json'

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }))
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn() }))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn() }))
beforeEach(() => vi.resetAllMocks())

it('maps the scan lifecycle to the existing Tauri commands and shared DTOs', async () => {
  invoke
    .mockResolvedValueOnce(contract.started)
    .mockResolvedValueOnce(contract.result)
    .mockResolvedValueOnce(contract.cancelAcknowledged)
    .mockResolvedValueOnce(undefined)
    .mockResolvedValueOnce(undefined)
  expect(await scanClient.start('/fixture')).toEqual(contract.started)
  expect(await scanClient.result(7)).toEqual(contract.result)
  expect(await scanClient.cancel(7)).toEqual(contract.cancelAcknowledged)
  await scanClient.dismiss(7)
  await scanClient.abandon(7)
  expect(invoke.mock.calls).toEqual([
    ['start_scan', { request: { targetPath: '/fixture' } }],
    ['get_scan_result', { scanId: 7 }],
    ['cancel_scan', { scanId: 7 }],
    ['dismiss_scan_result', { scanId: 7 }],
    ['abandon_scan', { scanId: 7 }],
  ])
})

it('unwraps progress events and returns the real unsubscribe function', async () => {
  const unlisten = vi.fn()
  const onProgress = vi.fn()
  listen.mockImplementation(async (event, callback) => {
    expect(event).toBe('scan-progress')
    callback({ payload: contract.progress })
    return unlisten
  })
  expect(await scanClient.subscribe(onProgress)).toBe(unlisten)
  expect(onProgress).toHaveBeenCalledExactlyOnceWith(contract.progress)
})

it('preserves structured errors and restricts folder selection to one directory', async () => {
  invoke.mockRejectedValue(contract.commandError)
  await expect(scanClient.result(7)).rejects.toEqual(contract.commandError)
  open.mockResolvedValue('/fixture')
  expect(await scanClient.chooseDirectory()).toBe('/fixture')
  expect(open).toHaveBeenCalledExactlyOnceWith({
    directory: true,
    multiple: false,
  })
})
