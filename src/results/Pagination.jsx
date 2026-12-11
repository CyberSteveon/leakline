export default function Pagination({ page, pageCount, onChange, label }) {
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
