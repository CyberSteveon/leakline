import { useState } from 'react'
import { scanClient } from './scanClient.js'
import { useScan } from './useScan.js'
import {
  FolderOpen,
  Play,
  FileSearch,
  StopCircle,
  RotateCw,
  ShieldCheck,
} from 'lucide-react'
import { BrandMark, GildedBar } from './Brand.jsx'
import ScanResults from './ScanResults.jsx'
import './App.css'

function App({ client = scanClient }) {
  const [targetPath, setTargetPath] = useState('')
  const {
    scanState,
    progress,
    result,
    scanError,
    busy,
    startScan,
    cancelScan,
    setScanError,
  } = useScan(client)

  const handleBrowse = async () => {
    try {
      const selectedPath = await client.chooseDirectory()
      if (selectedPath) {
        setTargetPath(selectedPath)
      }
    } catch {
      setScanError(
        'Could not open the folder picker. Enter a local directory path instead.',
      )
    }
  }

  return (
    <div className="app-shell">
      <header>
        <GildedBar className="app-header">
          <BrandMark />
          <h1>Leakline</h1>
          <p>Local repository scanner</p>
        </GildedBar>
      </header>
      <main>
        <form
          className="target-toolbar"
          onSubmit={(event) => {
            event.preventDefault()
            if (!busy) {
              startScan(targetPath)
            }
          }}
        >
          <label htmlFor="target-path">Target</label>
          <div className="target-input">
            <FolderOpen size={20} aria-hidden="true" />
            <input
              id="target-path"
              aria-label="Local repository directory"
              value={targetPath}
              onChange={(event) => setTargetPath(event.target.value)}
              placeholder="/path/to/your/project"
              disabled={busy}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
            />
          </div>
          <button type="button" onClick={handleBrowse} disabled={busy}>
            Choose folder
          </button>
          {busy ? (
            <button
              type="button"
              className="stop-button"
              onClick={cancelScan}
              disabled={scanState !== 'running'}
            >
              <StopCircle size={18} aria-hidden="true" />
              {scanState === 'cancelling'
                ? 'Cancellation requested…'
                : scanState === 'starting'
                  ? 'Starting…'
                  : 'Stop Scan'}
            </button>
          ) : (
            <button
              type="submit"
              className="primary-button"
              disabled={!targetPath.trim()}
            >
              {result ? (
                <RotateCw size={18} aria-hidden="true" />
              ) : (
                <Play size={18} aria-hidden="true" />
              )}
              {result ? 'Scan again' : 'Start Scan'}
            </button>
          )}
        </form>
        {scanError && (
          <p className="error-banner" role="alert">
            {scanError}
          </p>
        )}
        {busy && (
          <section className="scan-progress" aria-label="Scan progress">
            <div className="progress-heading">
              <h2>
                {scanState === 'cancelling'
                  ? 'Finishing cancellation'
                  : 'Scanning your repository'}
              </h2>
              <span>
                {progress
                  ? progress.phase.replaceAll('_', ' ')
                  : 'Preparing scan'}
              </span>
            </div>
            <progress
              aria-label="Files checked"
              max={progress?.selectedFiles || 1}
              value={
                progress?.phase === 'scanning_native' &&
                progress.selectedFiles > 0
                  ? Math.min(progress.processedFiles, progress.selectedFiles)
                  : undefined
              }
            />
            <p aria-live="polite">
              {progress
                ? `${progress.processedFiles.toLocaleString()} / ${progress.selectedFiles.toLocaleString()} selected files checked · ${progress.findingCount.toLocaleString()} potential secrets · ${progress.issueCount.toLocaleString()} scan warnings & errors`
                : 'Validating the target and preparing local checks.'}
            </p>
            <p className="muted">
              {scanState === 'cancelling'
                ? 'Waiting for the scanner to return the work completed so far.'
                : 'The final report will show potential secrets, file coverage, and any scan warnings or errors.'}
            </p>
          </section>
        )}
        {result && <ScanResults key={result.scanId} result={result} />}
        {!result && !busy && (
          <section className="empty-state">
            <FileSearch size={42} aria-hidden="true" />
            <p className="eyebrow">Local first. Focused checks.</p>
            <h2>Look closer at your code.</h2>
            <p>
              Choose a local repository to check for potential secrets.
              <br />
              Review potential secrets, file coverage, and scan warnings
              separately.
            </p>
            <div className="empty-hint">
              <ShieldCheck size={16} aria-hidden="true" /> Your files stay on
              this machine.
            </div>
          </section>
        )}
      </main>
      <footer className="app-footer">
        <p>
          <span className="footer-mark" aria-hidden="true">
            ///
          </span>{' '}
          Local only <span aria-hidden="true">·</span> Native rules{' '}
          <span aria-hidden="true">·</span> No files uploaded
        </p>
        <details className="scanner-availability">
          <summary>Scanner availability</summary>
          <p>
            Native scanning is ready. Gitleaks and Semgrep execution and
            installation are disabled for this release while their safety
            controls are redesigned. Existing external scanner binaries will not
            be run.
          </p>
        </details>
      </footer>
    </div>
  )
}

export default App
