import { useCallback, useEffect, useState } from 'react'
import { apiJson } from '../api/client'

export interface Pages<T> {
  rows: T[]
  loading: boolean
  error: unknown
  /** Charge la page suivante ; absent s'il n'y en a plus ou pendant une lecture. */
  more: (() => void) | undefined
}

/**
 * Liste lue page par page avec le curseur du serveur. Une page en échec garde les lignes déjà lues ; `more` la redemande.
 * `path` et `rowsOf` doivent rester les mêmes d'un rendu à l'autre.
 */
export function usePages<P extends { suivant?: string }, T extends { id: string }>(
  path: string,
  rowsOf: (page: P) => T[],
): Pages<T> {
  const [rows, setRows] = useState<T[]>([])
  const [next, setNext] = useState<string | undefined>(undefined)
  const [wanted, setWanted] = useState<{ cursor: string | undefined }>({ cursor: undefined })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<unknown>(null)

  useEffect(() => {
    let live = true
    const { cursor } = wanted
    apiJson<P>(cursor === undefined ? path : `${path}?curseur=${encodeURIComponent(cursor)}`).then(
      (page) => {
        if (!live) return
        const read = rowsOf(page)
        setRows((known) => (cursor === undefined ? read : [...known, ...read]))
        setNext(page.suivant)
        setLoading(false)
      },
      (e: unknown) => {
        if (!live) return
        setError(e)
        setLoading(false)
      },
    )
    return () => {
      live = false
    }
  }, [path, rowsOf, wanted])

  const more = useCallback(() => {
    setLoading(true)
    setError(null)
    setWanted({ cursor: next })
  }, [next])

  return { rows, loading, error, more: next !== undefined && !loading ? more : undefined }
}
