import { describe, it, expect, vi } from 'vitest'
const mocks = vi.hoisted(() => ({ render: vi.fn(), createRoot: vi.fn() }))
vi.mock('react-dom/client', () => ({ createRoot: mocks.createRoot }))
vi.mock('../App.jsx', () => ({ default: () => null }))
describe('desktop entry point', () => {
  it('mounts the application into the root', async () => {
    document.body.innerHTML = '<div id="root"></div>'
    mocks.createRoot.mockReturnValue({ render: mocks.render })
    await import('../main.jsx')
    expect(mocks.createRoot).toHaveBeenCalledWith(
      document.getElementById('root'),
    )
    expect(mocks.render).toHaveBeenCalledTimes(1)
  })
})
