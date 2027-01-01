import { useCallback, useEffect, useState } from 'react'
import { apiJson } from '../api/client'

export type Loadable<T> =
  | { status: 'loading' }
  | { status: 'ok'; data: T }
  | { status: 'error'; error: unknown }

/** Lecture JSON d'une ressource ; `reload` relance la requête. */
export function useApi<T>(path: string | null): { state: Loadable<T>; reload: () => void } {
  const [key, setKey] = useState(0)
  const [result, setResult] = useState<{ key: string; state: Loadable<T> } | null>(null)
  const id = `${path ?? ''}#${key}`
  useEffect(() => {
    if (path === null) return
    let live = true
    apiJson<T>(path).then(
      (data) => live && setResult({ key: id, state: { status: 'ok', data } }),
      (error: unknown) => live && setResult({ key: id, state: { status: 'error', error } }),
    )
    return () => {
      live = false
    }
  }, [path, id])
  const reload = useCallback(() => setKey((k) => k + 1), [])
  const state: Loadable<T> = result && result.key === id ? result.state : { status: 'loading' }
  return { state, reload }
}
