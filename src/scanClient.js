import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { open } from '@tauri-apps/plugin-dialog'

// This is the desktop transport boundary. The hook can use a plain fake client.
export const scanClient = {
  start: (targetPath) => invoke('start_scan', { request: { targetPath } }),
  cancel: (scanId) => invoke('cancel_scan', { scanId }),
  result: (scanId) => invoke('get_scan_result', { scanId }),
  dismiss: (scanId) => invoke('dismiss_scan_result', { scanId }),
  abandon: (scanId) => invoke('abandon_scan', { scanId }),
  subscribe: (onProgress) =>
    listen('scan-progress', ({ payload }) => onProgress(payload)),
  chooseDirectory: () => open({ directory: true, multiple: false }),
}

// Completion events may precede the start response. Stored results are
// authoritative; neither an event nor a transport failure implies completion.
export async function waitForResult(scanId, fetchResult, wait, isCurrent) {
  while (isCurrent()) {
    try {
      const result = await fetchResult(scanId)
      if (result?.scanId !== scanId) {
        throw new Error('Unexpected scan result.')
      }
      return result
    } catch (error) {
      if (error?.code !== 'scan_running') {
        throw error
      }
      if (isCurrent()) {
        await wait()
      }
    }
  }
  return null
}
