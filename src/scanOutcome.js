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
