import { useRef, useState } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  Files,
  ScanLine,
} from 'lucide-react'
import { classifyOutcome, describeOutcome } from './scanOutcome.js'
import { GildedBar } from './Brand.jsx'

const PAGE_SIZE = 50
const TABS = ['findings', 'coverage', 'issues']
const TAB_LABELS = {
  findings: 'Potential secrets',
  coverage: 'File coverage',
  issues: 'Scan warnings & errors',
}
const COVERAGE_FIELDS = [
  ['inspectedEntries', 'Filesystem entries inspected'],
  ['unsupportedEntries', 'Unsupported filesystem entries'],
  ['discoveredFiles', 'Files discovered'],
  ['eligibleFiles', 'Eligible files'],
  ['selectedFiles', 'Files selected'],
  ['nativeProcessedFiles', 'Files checked by native rules'],
  ['selectedBytes', 'Selected bytes'],
  ['skippedByPolicy', 'Outside file policy'],
  ['excludedVcsEntries', 'VCS entries excluded'],
  ['excludedDependencyDirectories', 'Dependency directories excluded'],
  ['skippedSymlinks', 'Symlinks skipped'],
  ['skippedOversized', 'Oversized files skipped'],
  ['unreadableFiles', 'Unreadable files'],
  ['traversalErrors', 'Traversal errors'],
]

function locationLabel(location) {
  if (!location) {
    return 'Location unavailable'
  }
  const { relativePath, startLine, startColumn, endLine, endColumn } = location
  let label = relativePath
  if (startLine != null) {
    label += `:${startLine}`
    if (startColumn != null) {
      label += `:${startColumn}`
    }
    if (
      endLine != null &&
      (endLine !== startLine || endColumn !== startColumn)
    ) {
      label += `–${endLine}`
      if (endColumn != null) {
        label += `:${endColumn}`
      }
    }
  }
  return label
}

function SeverityBadge({ severity }) {
  return (
    <span className={`severity-badge severity-${severity}`}>{severity}</span>
  )
}

function FindingDetail({ finding }) {
  return (
    <section className="finding-detail" aria-labelledby="finding-title">
      <GildedBar className="detail-heading">
        <h2 id="finding-title">{finding.title}</h2>
        <SeverityBadge severity={finding.severity} />
      </GildedBar>
      <dl className="detail-fields">
        <div>
          <dt>Rule</dt>
          <dd>
            <code>{finding.ruleId}</code>
          </dd>
        </div>
        <div>
          <dt>Why this was flagged</dt>
          <dd>{finding.description}</dd>
        </div>
        <div>
          <dt>Recommended action</dt>
          <dd>
            {finding.remediation ||
              'Review this potential secret in your local editor to determine the appropriate action.'}
          </dd>
        </div>
        <div>
          <dt>Location</dt>
          <dd className="file-path">{locationLabel(finding.location)}</dd>
        </div>
        <div>
          <dt>Scanner</dt>
          <dd>{finding.scannerId}</dd>
        </div>
      </dl>
      <p className="detail-note">
        Matched values and source lines are not displayed.
      </p>
    </section>
  )
}

function Pagination({ page, pageCount, onChange, label }) {
  if (pageCount <= 1) {
    return null
  }
  return (
    <nav className="pagination" aria-label={`${label} pages`}>
      <button
        onClick={() => onChange(page - 1)}
        disabled={page === 0}
        aria-label={`Previous ${label.toLowerCase()} page`}
      >
        Previous
      </button>
      <span>
        Page {page + 1} of {pageCount}
      </span>
      <button
        onClick={() => onChange(page + 1)}
        disabled={page + 1 === pageCount}
        aria-label={`Next ${label.toLowerCase()} page`}
      >
        Next
      </button>
    </nav>
  )
}

function Findings({ findings }) {
  const [selectedId, setSelectedId] = useState(findings[0]?.findingId)
  const [page, setPage] = useState(0)
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('all')
  const search = query.trim().toLocaleLowerCase()
  const filtered = findings.filter(
    (finding) =>
      (severity === 'all' || finding.severity === severity) &&
      [finding.location?.relativePath, finding.ruleId, finding.title].some(
        (value) => value?.toLocaleLowerCase().includes(search),
      ),
  )
  const selected =
    filtered.find((finding) => finding.findingId === selectedId) ||
    filtered[page * PAGE_SIZE]
  if (!findings.length) {
    return (
      <div className="empty-state compact-empty">
        <FileSearch aria-hidden="true" />
        <h2>No potential secrets to display</h2>
        <p>
          Review file coverage and scan warnings before interpreting this
          result.
        </p>
      </div>
    )
  }
  const visibleFindings = filtered.slice(
    page * PAGE_SIZE,
    (page + 1) * PAGE_SIZE,
  )
  return (
    <>
      <div className="review-filters">
        <label>
          Search path, rule, or detection
          <input
            type="search"
            value={query}
            placeholder="e.g. config.py or generic.secret"
            onChange={(event) => {
              setQuery(event.target.value)
              setPage(0)
            }}
          />
        </label>
        <label>
          Severity
          <select
            value={severity}
            onChange={(event) => {
              setSeverity(event.target.value)
              setPage(0)
            }}
          >
            <option value="all">All severities</option>
            {['critical', 'high', 'medium', 'low', 'minimal'].map((level) => (
              <option key={level} value={level}>
                {level}
              </option>
            ))}
          </select>
        </label>
        <button
          onClick={() => {
            setQuery('')
            setSeverity('all')
            setPage(0)
          }}
          disabled={!query && severity === 'all'}
        >
          Clear filters
        </button>
      </div>
      <p className="filter-summary" aria-live="polite">
        Showing {filtered.length.toLocaleString()} of{' '}
        {findings.length.toLocaleString()} potential secrets. Filters do not
        change the scan report.
      </p>
      {!filtered.length && (
        <p className="results-card">
          No potential secrets match these filters. Clear filters to see the
          full report.
        </p>
      )}
      <div className="findings-layout" hidden={!filtered.length}>
        <div className="findings-list">
          <div
            className="table-scroll"
            role="region"
            aria-label="Potential secrets table"
            tabIndex={0}
          >
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Detection</th>
                  <th>Location</th>
                </tr>
              </thead>
              <tbody>
                {visibleFindings.map((finding) => (
                  <tr
                    key={finding.findingId}
                    className={
                      finding.findingId === selected?.findingId
                        ? 'selected-row'
                        : ''
                    }
                  >
                    <td>
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td>
                      <button
                        className="finding-select"
                        aria-pressed={finding.findingId === selected?.findingId}
                        onClick={() => setSelectedId(finding.findingId)}
                      >
                        {finding.title}
                      </button>
                    </td>
                    <td className="file-path">
                      {locationLabel(finding.location)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination
            page={page}
            pageCount={Math.ceil(filtered.length / PAGE_SIZE)}
            label="Potential secrets"
            onChange={(nextPage) => {
              setPage(nextPage)
              setSelectedId(filtered[nextPage * PAGE_SIZE].findingId)
            }}
          />
        </div>
        {selected && <FindingDetail finding={selected} />}
      </div>
    </>
  )
}

function Coverage({ result }) {
  return (
    <div className="coverage-layout">
      <section className="results-card" aria-labelledby="coverage-heading">
        <h2 id="coverage-heading">File coverage</h2>
        <p>
          Counts describe the work completed within this scan’s scope and
          limits. Nested .venv, venv, and node_modules directories are excluded
          by default. Select one directly as the target to scan its contents.
        </p>
        <dl className="coverage-counts">
          {COVERAGE_FIELDS.map(([key, label]) => (
            <div key={key}>
              <dt>{label}</dt>
              <dd>{(result.coverage[key] ?? 0).toLocaleString()}</dd>
            </div>
          ))}
          <div>
            <dt>Resource limit reached</dt>
            <dd>{result.coverage.resourceLimitReached ? 'Yes' : 'No'}</dd>
          </div>
          <div>
            <dt>Candidate limit reached</dt>
            <dd>{result.coverage.candidateLimitReached ? 'Yes' : 'No'}</dd>
          </div>
        </dl>
      </section>
      <section className="results-card" aria-labelledby="scanners-heading">
        <h2 id="scanners-heading">Scanner outcomes</h2>
        <p>
          These statuses describe scanner execution, not whether your code
          contains secrets.
        </p>
        <ul className="scanner-runs">
          {['native', 'gitleaks', 'semgrep'].map((id) => {
            const run = result.scannerRuns.find((run) => run.scannerId === id)
            return (
              <li key={id}>
                <strong>
                  {id}: {run ? run.status.replaceAll('_', ' ') : 'not run'}
                </strong>
                {run && (
                  <span>
                    {run.findingsCount ?? 0} potential secrets ·{' '}
                    {run.issuesCount ?? 0} scan warnings &amp; errors
                  </span>
                )}
              </li>
            )
          })}
        </ul>
        <p>Gitleaks and Semgrep are disabled in this native-only release.</p>
      </section>
    </div>
  )
}

function Issues({ issues }) {
  const [page, setPage] = useState(0)
  return (
    <section className="results-card" aria-labelledby="issues-heading">
      <h2 id="issues-heading">Scan warnings &amp; errors</h2>
      <p>
        {issues.length
          ? 'These are problems encountered while scanning, such as unreadable files or skipped symlinks. Potential secrets are listed separately.'
          : 'No scan warnings or errors were reported. This does not mean no potential secrets were found. Check Potential secrets for detections and File coverage for exclusions.'}
      </p>
      <ul className="issue-list">
        {issues.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map((issue) => (
          <li key={issue.issueId}>
            <div className="issue-heading">
              <span className={`issue-severity issue-${issue.severity}`}>
                {issue.severity}
              </span>
              <span>
                {issue.stage}
                {issue.scannerId && ` · ${issue.scannerId}`}
              </span>
            </div>
            <p>{issue.message}</p>
            {issue.relativePath && (
              <p className="file-path">{issue.relativePath}</p>
            )}
            <code className="issue-code">{issue.code}</code>
          </li>
        ))}
      </ul>
      <Pagination
        page={page}
        pageCount={Math.ceil(issues.length / PAGE_SIZE)}
        label="Scan warnings & errors"
        onChange={setPage}
      />
    </section>
  )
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
