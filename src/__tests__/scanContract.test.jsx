import { fireEvent, render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import App from '../App.jsx'
import contract from '../../tests/fixtures/scan-contract.json'

it('renders the Rust-verified wire report through the real scan lifecycle', async () => {
  const client = {
    subscribe: vi.fn().mockResolvedValue(vi.fn()),
    start: vi.fn().mockResolvedValue(contract.started),
    result: vi.fn().mockResolvedValue(contract.result),
    dismiss: vi.fn().mockResolvedValue(undefined),
    abandon: vi.fn().mockResolvedValue(undefined),
  }
  render(<App client={client} />)
  fireEvent.change(
    screen.getByRole('textbox', { name: 'Local repository directory' }),
    { target: { value: contract.request.targetPath } },
  )
  fireEvent.click(screen.getByRole('button', { name: 'Start Scan' }))
  expect(await screen.findByRole('status')).toHaveTextContent('Partial scan')
  expect(
    screen.getByRole('button', { name: 'Synthetic assignment' }),
  ).toBeVisible()
  expect(
    screen.getByText('config.env:1:10–1:20', { selector: 'td' }),
  ).toBeVisible()
  fireEvent.click(screen.getByRole('tab', { name: /Scan warnings & errors/ }))
  expect(screen.getByText(contract.result.issues[0].message)).toBeVisible()
  fireEvent.click(screen.getByRole('tab', { name: 'File coverage' }))
  expect(screen.getByText('native: partial')).toBeVisible()
  expect(client.dismiss).toHaveBeenCalledWith(7)
})
