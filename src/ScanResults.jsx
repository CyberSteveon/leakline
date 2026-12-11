import { useRef, useState } from 'react'
import { AlertTriangle, CheckCircle2, Files, ScanLine } from 'lucide-react'
import { classifyOutcome, describeOutcome } from './scanOutcome.js'
import Findings from './results/Findings.jsx'
import Coverage from './results/Coverage.jsx'
import Issues from './results/Issues.jsx'

const TABS = ['findings', 'coverage', 'issues']
const TAB_LABELS = {
  findings: 'Potential secrets',
  coverage: 'File coverage',
  issues: 'Scan warnings & errors',
}
export default function ScanResults({ result }) {
  const [activeTab, setActiveTab] = useState('findings')
  const tabRefs = useRef({})
  const description = describeOutcome(result)
  const outcome = classifyOutcome(result)
  const noFindings = outcome === 'no_findings'
  const heading = {
    findings: 'Scan completed',
    no_findings: 'Scan completed',
    partial: 'Partial scan',
    failed: 'Scan failed',
    cancelled: 'Scan cancelled',
    completed_with_issues: 'Scan finished with warnings or errors',
    incomplete: 'Review scan coverage',
    no_files: 'No files checked',
    unknown: 'Unknown scan outcome',
  }[outcome]
  const OutcomeIcon = noFindings ? CheckCircle2 : AlertTriangle

  function selectTab(tab, focus = false) {
    setActiveTab(tab)
    if (focus) {
      tabRefs.current[tab]?.focus()
    }
  }

  function handleTabKey(event, tab) {
    const index = TABS.indexOf(tab)
    const nextTab = {
      ArrowRight: TABS[(index + 1) % TABS.length],
      ArrowLeft: TABS[(index + TABS.length - 1) % TABS.length],
      Home: TABS[0],
      End: TABS[TABS.length - 1],
    }[event.key]
    if (nextTab) {
      event.preventDefault()
      selectTab(nextTab, true)
    }
  }

  return (
    <section className="scan-results" aria-label="Scan results">
      <div
        className={`outcome-banner ${noFindings ? 'outcome-complete' : 'outcome-attention'}`}
      >
        <OutcomeIcon aria-hidden="true" />
        <div role="status">
          <h2>{heading}</h2>
          <p>{description}</p>
        </div>
        <button
          className="text-button"
          onClick={() =>
            selectTab(result.issues.length ? 'issues' : 'coverage', true)
          }
        >
          {result.issues.length
            ? 'Review scan warnings & errors'
            : 'Review file coverage'}
        </button>
      </div>
      <p className="scan-target">
        Scanned target{' '}
        <span className="file-path">{result.target.displayPath}</span>
      </p>
      <div className="metrics">
        <div className="metric">
          <ScanLine aria-hidden="true" />
          <div>
            <strong>{result.findings.length.toLocaleString()}</strong> potential
            secrets
          </div>
        </div>
        <div className="metric">
          <Files aria-hidden="true" />
          <div>
            <strong>
              {result.coverage.nativeProcessedFiles.toLocaleString()}
            </strong>
            <span>
              {' '}
              / {result.coverage.selectedFiles.toLocaleString()} files checked
            </span>
          </div>
        </div>
        <div className="metric">
          <AlertTriangle aria-hidden="true" />
          <div>
            <strong>{result.issues.length.toLocaleString()}</strong> scan
            warnings &amp; errors
          </div>
        </div>
      </div>
      <div
        className="result-tabs"
        role="tablist"
        aria-label="Scan result views"
      >
        {TABS.map((tab) => (
          <button
            key={tab}
            id={`tab-${tab}`}
            ref={(node) => {
              tabRefs.current[tab] = node
            }}
            role="tab"
            aria-selected={activeTab === tab}
            aria-controls={`panel-${tab}`}
            tabIndex={activeTab === tab ? 0 : -1}
            onClick={() => selectTab(tab)}
            onKeyDown={(event) => handleTabKey(event, tab)}
          >
            {TAB_LABELS[tab]}
            <span className="tab-count">
              {tab === 'findings'
                ? result.findings.length.toLocaleString()
                : tab === 'issues'
                  ? result.issues.length.toLocaleString()
                  : null}
            </span>
          </button>
        ))}
      </div>
      {TABS.map((tab) => (
        <div
          key={tab}
          id={`panel-${tab}`}
          role="tabpanel"
          aria-labelledby={`tab-${tab}`}
          hidden={activeTab !== tab}
          tabIndex={0}
        >
          {tab === 'findings' && <Findings findings={result.findings} />}
          {tab === 'coverage' && <Coverage result={result} />}
          {tab === 'issues' && <Issues issues={result.issues} />}
        </div>
      ))}
    </section>
  )
}
