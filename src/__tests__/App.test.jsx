import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import App from '../App.jsx'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { open } from '@tauri-apps/plugin-dialog'
vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }))
vi.mock('@tauri-apps/api/event', () => ({ listen: vi.fn() }))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn() }))
let progressListener
let finalResult
let startError
let resultError
let unlisten
function report(status = 'completed') {
  return {
    scanId: 7,
    status,
    target: { displayPath: '/fixture' },
    findings: [],
    issues: [],
    summary: { findingCount: 0 },
    coverage: {
      nativeProcessedFiles: 1,
      selectedFiles: 1,
      skippedByPolicy: 0,
      excludedVcsEntries: 0,
      skippedSymlinks: 0,
      skippedOversized: 0,
    },
    scannerRuns: [{ scannerId: 'native', status: 'completed' }],
  }
}
beforeEach(() => {
  vi.resetAllMocks()
  finalResult = report()
  startError = null
  resultError = null
  unlisten = vi.fn()
  listen.mockImplementation(async (_, listener) => {
    progressListener = listener
    return unlisten
  })
  invoke.mockImplementation(async (command) => {
    switch (command) {
      case 'get_dependency_status':
        return { gitleaks_installed: false, semgrep_installed: false }
      case 'start_scan':
        if (startError) {
          throw startError
        }
        return { scanId: 7 }
      case 'get_scan_result':
        if (resultError) {
          throw resultError
        }
        if (!finalResult) {
          throw { code: 'scan_running' }
        }
        return finalResult
      case 'cancel_scan':
        return { scanId: 7 }
      case 'abandon_scan':
      case 'dismiss_scan_result':
        return undefined
      default:
        throw new Error('Unexpected command')
    }
  })
})
async function start() {
  render(<App />)
  fireEvent.change(screen.getByPlaceholderText('/path/to/your/project'), {
    target: { value: '/fixture' },
  })
  fireEvent.click(screen.getByRole('button', { name: 'Start Scan' }))
  await waitFor(() =>
    expect(invoke).toHaveBeenCalledWith('start_scan', {
      request: { targetPath: '/fixture' },
    }),
  )
}
describe('scan lifecycle', () => {
  it('does not offer or probe external scanners in the native-only preview', () => {
    render(<App />)
    expect(
      screen.getByText(/execution and installation are disabled/),
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Install Missing' })).toBeNull()
    expect(invoke).not.toHaveBeenCalled()
  })
  it('renders an authoritative completed report and releases its backend copy', async () => {
    await start()
    expect(await screen.findByRole('status')).toHaveTextContent(
      'No potential secrets detected by the checks that ran.',
    )
    fireEvent.click(screen.getByRole('tab', { name: 'File coverage' }))
    expect(screen.getByText('gitleaks: not run')).toBeVisible()
    await waitFor(() =>
      expect(invoke).toHaveBeenCalledWith('dismiss_scan_result', { scanId: 7 }),
    )
    expect(unlisten).toHaveBeenCalled()
  })
  it.each(['partial', 'failed', 'completed_with_issues', 'cancelled'])(
    'never calls %s scans clean',
    async (status) => {
      finalResult = report(status)
      await start()
      expect(await screen.findByRole('status')).not.toHaveTextContent(
        'No potential secrets detected by the checks that ran.',
      )
    },
  )
  it('shows rejected targets without pretending a scan completed', async () => {
    startError = { message: 'Target unavailable.' }
    await start()
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Target unavailable.',
    )
    expect(screen.queryByRole('status')).toBeNull()
  })
  it('shows transport failure without creating an empty result', async () => {
    resultError = new Error('offline')
    await start()
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'No conclusion is available.',
    )
    expect(screen.queryByRole('status')).toBeNull()
  })
  it('uses the folder picker and reports picker errors without logging paths', async () => {
    open
      .mockResolvedValueOnce('/fixture')
      .mockRejectedValueOnce(new Error('private error detail'))
    render(<App />)
    fireEvent.click(screen.getByRole('button', { name: 'Choose folder' }))
    await waitFor(() =>
      expect(
        screen.getByRole('textbox', { name: 'Local repository directory' }),
      ).toHaveValue('/fixture'),
    )
    expect(open).toHaveBeenCalledWith({ directory: true, multiple: false })
    fireEvent.click(screen.getByRole('button', { name: 'Choose folder' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Enter a local directory path instead.',
    )
    expect(screen.queryByText('private error detail')).not.toBeInTheDocument()
  })
  it('reports native progress without treating it as a final outcome', async () => {
    finalResult = null
    await start()
    await screen.findByRole('button', { name: 'Stop Scan' })
    act(() =>
      progressListener({
        payload: {
          scanId: 7,
          phase: 'scanning_native',
          processedFiles: 2,
          selectedFiles: 4,
          findingCount: 1,
          issueCount: 0,
        },
      }),
    )
    expect(
      screen.getByRole('progressbar', { name: 'Files checked' }),
    ).toHaveAttribute('value', '2')
    expect(screen.getByText(/2 \/ 4 selected files checked/)).toBeVisible()
    expect(screen.queryByRole('status')).toBeNull()
    finalResult = report()
    await screen.findByRole('status')
  })
  it('ignores other scans and waits for the stored cancellation result', async () => {
    finalResult = null
    await start()
    await screen.findByRole('button', { name: 'Stop Scan' })
    act(() =>
      progressListener({ payload: { scanId: 99, phase: 'wrong-scan' } }),
    )
    expect(screen.queryByText(/wrong-scan/)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Stop Scan' }))
    expect(
      await screen.findByRole('button', { name: 'Cancellation requested…' }),
    ).toBeDisabled()
    expect(screen.queryByRole('status')).toBeNull()
    finalResult = report('cancelled')
    expect(await screen.findByRole('status')).toHaveTextContent(
      'Scan cancelled.',
    )
  })
})
