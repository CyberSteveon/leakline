// Completion events can precede start_scan's response. The stored result keyed by
// the returned scan ID is authoritative; progress events are advisory only.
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
      await wait()
    }
  }
  return null
}

// Share one classification between the outcome copy and its visual treatment.
export function classifyOutcome(result) {
  switch (result.status) {
    case 'cancelled':
    case 'partial':
    case 'failed':
    case 'completed_with_issues':
      return result.status
    case 'completed':
      if (
        result.issues.length ||
        !result.scannerRuns.length ||
        result.scannerRuns.some((run) => run.status !== 'completed')
      ) {
        return 'incomplete'
      }
      if (result.findings.length) {
        return 'findings'
      }
      if (!result.coverage.nativeProcessedFiles) {
        return 'no_files'
      }
      return 'no_findings'
    default:
      return 'unknown'
  }
}

export function describeOutcome(result) {
  return {
    cancelled:
      'Scan cancelled. Results cover only work completed before cancellation.',
    partial: 'Partial scan. Some checks or files were not completed.',
    failed: 'Scan failed. No reliable conclusion is available.',
    completed_with_issues:
      'Scan finished with warnings or errors. Review file coverage before interpreting the potential secrets.',
    incomplete: 'Scan coverage is incomplete. Review the scanner outcomes.',
    findings:
      'Scan completed. Potential secrets were detected and need review.',
    no_files: 'No eligible files were checked by native rules.',
    no_findings: 'No potential secrets detected by the checks that ran.',
    unknown: 'Scan outcome unknown. No conclusion is available.',
  }[classifyOutcome(result)]
}
