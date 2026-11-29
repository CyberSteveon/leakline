export function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 48 40" aria-hidden="true">
      <path d="M3 25 25 3h13L16 25Z" fill="currentColor" />
      <path d="m20 37 22-22H29L7 37Z" fill="var(--gold)" />
      <path d="m19 19 6 6 5-5-6-6Z" fill="var(--mako)" />
    </svg>
  )
}

export function GildedBar({ children, className = '' }) {
  return (
    <div className={`gilded-bar ${className}`}>
      {['left', 'right'].map((side) => (
        <svg
          key={side}
          className={`bar-flare bar-flare-${side}`}
          viewBox="0 0 150 80"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <path d="M0 0h145C77 9 79 60 0 80Z" fill="#482a40" />
          <path d="M0 0h93C48 20 41 42 0 51Z" fill="#583145" />
          <path
            d="M0 79C76 58 77 9 145 1M0 51C41 42 48 20 93 1"
            fill="none"
            stroke="var(--gold)"
            strokeWidth="1"
          />
        </svg>
      ))}
      <div className="bar-content">{children}</div>
    </div>
  )
}
