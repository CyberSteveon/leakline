import { useState } from 'react'
import { FileSearch } from 'lucide-react'
import { GildedBar } from '../Brand.jsx'
import Pagination from './Pagination.jsx'
import { PAGE_SIZE, locationLabel } from './viewHelpers.js'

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

export default function Findings({ findings }) {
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
