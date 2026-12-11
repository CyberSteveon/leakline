import { useState } from 'react'
import Pagination from './Pagination.jsx'
import { PAGE_SIZE } from './viewHelpers.js'

export default function Issues({ issues }) {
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
