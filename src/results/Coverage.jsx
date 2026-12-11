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

export default function Coverage({ result }) {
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
