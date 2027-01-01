import { useEffect, useState } from 'react'

/** Secondes jusqu'à deux minutes, puis minutes, puis heures : arrondi vers le haut, jamais trop tôt. */
export function delai(seconds: number): string {
  if (seconds < 120) return `${seconds} s`
  const minutes = Math.ceil(seconds / 60)
  if (minutes < 60) return `${minutes} min`
  const reste = minutes % 60
  return `${Math.floor(minutes / 60)} h${reste > 0 ? ` ${reste} min` : ''}`
}

/** Compte à rebours Retry-After (SEC08). */
export function RetryAfter({ seconds }: { seconds: number }) {
  const [left, setLeft] = useState(seconds)
  useEffect(() => {
    const t = setInterval(() => setLeft((s) => (s > 0 ? s - 1 : 0)), 1000)
    return () => clearInterval(t)
  }, [])
  return (
    <p className="retry-after" data-testid="retry-after">
      {left > 0 ? `Réessayez dans ${delai(left)}.` : 'Vous pouvez réessayer.'}
    </p>
  )
}
