export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className={className}>
      <rect x="2" y="7" width="28" height="18" rx="4" className="fill-primary" />
      <path
        d="M6 16h5l2.5-5 4 10 2.5-5H26"
        fill="none"
        className="stroke-background"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
