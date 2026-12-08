import { useEffect, useState } from 'react'

/** Compte à rebours Retry-After (SEC08). */
export function RetryAfter({ seconds }: { seconds: number }) {
  const [left, setLeft] = useState(seconds)
  useEffect(() => {
    const t = setInterval(() => setLeft((s) => (s > 0 ? s - 1 : 0)), 1000)
    return () => clearInterval(t)
  }, [])
  return (
    <p className="retry-after" data-testid="retry-after">
      {left > 0 ? `Réessayez dans ${left} s.` : 'Vous pouvez réessayer.'}
    </p>
  )
}
