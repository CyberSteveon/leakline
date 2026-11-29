import { describe, expect, it } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'
import ScanResults from '../ScanResults.jsx'
import { scanResult } from './fixtures/scanResult.js'

describe('scan result views', () => {
  it.each([
    { issues: [{ issueId: 'synthetic', message: 'Scan issue' }] },
    { scannerRuns: [] },
    { scannerRuns: [{ scannerId: 'native', status: 'failed' }] },
    { coverage: { nativeProcessedFiles: 0, selectedFiles: 0 } },
  ])(
    'does not give inconsistent or empty completed reports a success banner (%j)',
    (change) => {
      const result = {
        ...scanResult(),
        status: 'completed',
        findings: [],
        issues: [],
        scannerRuns: [{ scannerId: 'native', status: 'completed' }],
        ...change,
      }
      render(<ScanResults result={result} />)
      expect(
        screen.queryByRole('heading', { name: 'Scan completed' }),
      ).not.toBeInTheDocument()
      expect(screen.getByRole('status')).not.toHaveTextContent(
        'No potential secrets detected by the checks that ran.',
      )
    },
  )
  it('filters by severity and path or rule without changing report totals', () => {
    render(<ScanResults result={scanResult()} />)
    fireEvent.change(screen.getByRole('combobox', { name: 'Severity' }), {
      target: { value: 'high' },
    })
    expect(within(screen.getByRole('table')).getAllByRole('row')).toHaveLength(
      2,
    )
    expect(screen.getByRole('region', { name: 'AWS access key' })).toBeVisible()
    expect(
      screen.getByRole('tab', { name: /Potential secrets/ }),
    ).toHaveTextContent('3')
    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'missing-path' },
    })
    expect(screen.getByText(/No potential secrets match/)).toBeVisible()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: 'CRYPTO.PRIVATE_KEY' },
    })
    expect(screen.getByRole('region', { name: 'Private key' })).toBeVisible()
    fireEvent.change(screen.getByRole('searchbox'), {
      target: { value: '.env.local' },
    })
    expect(
      screen.getByRole('region', { name: 'Secret assignment' }),
    ).toBeVisible()
  })

  it('selects findings and shows normalized metadata and location ranges', () => {
    render(<ScanResults result={scanResult()} />)
    expect(
      screen.getByRole('region', { name: 'Private key' }),
    ).toHaveTextContent('crypto.private_key')
    fireEvent.click(screen.getByRole('button', { name: 'AWS access key' }))
    const detail = screen.getByRole('region', { name: 'AWS access key' })
    expect(detail).toHaveTextContent('src/config.ts:24:8–24:28')
    expect(detail).toHaveTextContent('Review and rotate the credential')
    expect(
      screen.getByRole('button', { name: 'AWS access key' }),
    ).toHaveAttribute('aria-pressed', 'true')
    fireEvent.click(screen.getByRole('button', { name: 'Secret assignment' }))
    expect(
      screen.getByRole('region', { name: 'Secret assignment' }),
    ).toHaveTextContent('Review this potential secret in your local editor')
  })

  it('opens and focuses issues from a partial-scan banner', () => {
    render(<ScanResults result={scanResult()} />)
    expect(screen.getByRole('status')).toHaveTextContent('Partial scan.')
    fireEvent.click(
      screen.getByRole('button', { name: 'Review scan warnings & errors' }),
    )
    expect(
      screen.getByRole('tab', { name: /scan warnings & errors/i }),
    ).toHaveFocus()
    const panel = screen.getByRole('tabpanel')
    expect(panel).toHaveTextContent('File could not be read.')
    expect(panel).toHaveTextContent('config/locked.json')
    expect(panel).toHaveTextContent('file_unreadable')
    expect(panel).toHaveTextContent('Potential secrets are listed separately')
  })

  it('supports arrow, Home, and End navigation between tabs without losing selection', () => {
    render(<ScanResults result={scanResult()} />)
    fireEvent.click(screen.getByRole('button', { name: 'AWS access key' }))
    const findings = screen.getByRole('tab', { name: /potential secrets/i })
    fireEvent.keyDown(findings, { key: 'ArrowRight' })
    const coverage = screen.getByRole('tab', { name: 'File coverage' })
    expect(coverage).toHaveFocus()
    expect(coverage).toHaveAttribute('aria-selected', 'true')
    expect(findings).toHaveAttribute('tabindex', '-1')
    fireEvent.keyDown(coverage, { key: 'End' })
    expect(
      screen.getByRole('tab', { name: /scan warnings & errors/i }),
    ).toHaveFocus()
    fireEvent.keyDown(
      screen.getByRole('tab', { name: /scan warnings & errors/i }),
      {
        key: 'ArrowRight',
      },
    )
    expect(findings).toHaveFocus()
    expect(
      screen.getByRole('button', { name: 'AWS access key' }),
    ).toHaveAttribute('aria-pressed', 'true')
    fireEvent.keyDown(findings, { key: 'ArrowLeft' })
    fireEvent.keyDown(
      screen.getByRole('tab', { name: /scan warnings & errors/i }),
      {
        key: 'Home',
      },
    )
    expect(findings).toHaveFocus()
  })

  it('shows exclusions, limits, and scanner outcomes separately from findings', () => {
    const result = scanResult()
    result.coverage.excludedDependencyDirectories = 1
    result.coverage.resourceLimitReached = true
    result.coverage.candidateLimitReached = true
    render(<ScanResults result={result} />)
    fireEvent.click(screen.getByRole('tab', { name: 'File coverage' }))
    const panel = screen.getByRole('tabpanel')
    expect(panel).toHaveTextContent('Dependency directories excluded1')
    expect(panel).toHaveTextContent('Nested .venv, venv, and node_modules')
    expect(panel).toHaveTextContent('Symlinks skipped1')
    expect(panel).toHaveTextContent('Oversized files skipped1')
    expect(panel).toHaveTextContent('Unreadable files1')
    expect(panel).toHaveTextContent('Resource limit reachedYes')
    expect(panel).toHaveTextContent('Candidate limit reachedYes')
    expect(panel).toHaveTextContent('native: partial')
    expect(panel).toHaveTextContent('gitleaks: not run')
    expect(panel).toHaveTextContent('semgrep: not run')
  })

  it('paginates a large finding report and selects the first finding on each page', () => {
    const result = scanResult()
    result.findings = Array.from({ length: 101 }, (_, index) => ({
      ...result.findings[0],
      findingId: `f-${index}`,
      title: `Finding ${index + 1}`,
    }))
    render(<ScanResults result={result} />)
    expect(within(screen.getByRole('table')).getAllByRole('row')).toHaveLength(
      51,
    )
    expect(
      screen.getByRole('button', { name: 'Previous potential secrets page' }),
    ).toBeDisabled()
    fireEvent.click(
      screen.getByRole('button', { name: 'Next potential secrets page' }),
    )
    expect(screen.getByRole('region', { name: 'Finding 51' })).toBeVisible()
    fireEvent.click(
      screen.getByRole('button', { name: 'Next potential secrets page' }),
    )
    expect(within(screen.getByRole('table')).getAllByRole('row')).toHaveLength(
      2,
    )
    expect(
      screen.getByRole('button', { name: 'Next potential secrets page' }),
    ).toBeDisabled()
    fireEvent.click(
      screen.getByRole('button', { name: 'Previous potential secrets page' }),
    )
    expect(screen.getByRole('button', { name: 'Finding 51' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
  })

  it('paginates issues independently from findings', () => {
    const result = scanResult()
    result.issues = Array.from({ length: 51 }, (_, index) => ({
      ...result.issues[0],
      issueId: `i-${index}`,
      message: `Issue ${index + 1}`,
    }))
    render(<ScanResults result={result} />)
    fireEvent.click(
      screen.getByRole('button', { name: 'Review scan warnings & errors' }),
    )
    expect(
      within(screen.getByRole('tabpanel')).getAllByRole('listitem'),
    ).toHaveLength(50)
    fireEvent.click(
      screen.getByRole('button', { name: 'Next scan warnings & errors page' }),
    )
    expect(screen.getByRole('tabpanel')).toHaveTextContent('Issue 51')
    expect(
      screen.getByRole('button', { name: 'Next scan warnings & errors page' }),
    ).toBeDisabled()
  })

  it.each([
    'partial',
    'failed',
    'cancelled',
    'completed_with_issues',
    'unknown',
  ])(
    'keeps the %s outcome visible when no findings are available',
    (status) => {
      const result = { ...scanResult(), status, findings: [], issues: [] }
      render(<ScanResults result={result} />)
      expect(screen.getByRole('status')).not.toHaveTextContent(
        'No potential secrets detected by the checks that ran.',
      )
      expect(
        screen.queryByRole('heading', { name: 'Scan completed' }),
      ).not.toBeInTheDocument()
      expect(
        screen.getByText(
          'Review file coverage and scan warnings before interpreting this result.',
        ),
      ).toBeVisible()
      fireEvent.click(
        screen.getByRole('button', { name: 'Review file coverage' }),
      )
      expect(screen.getByRole('tab', { name: 'File coverage' })).toHaveFocus()
    },
  )
})
