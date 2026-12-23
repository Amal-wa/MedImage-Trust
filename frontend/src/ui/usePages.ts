import { useCallback, useEffect, useState } from 'react'
import { apiJson } from '../api/client'

export interface Pages<T> {
  rows: T[]
  loading: boolean
  error: unknown
  /** Charge la page suivante ; absent s'il n'y en a plus ou pendant une lecture. */
  more: (() => void) | undefined
  /** Relit la première page ; les lignes déjà lues restent affichées en attendant. */
  reload: () => void
}

/**
 * Liste lue page par page avec le curseur du serveur. Une page en échec garde les lignes déjà lues ; `more` la redemande.
 * `path`, `rowsOf` et `filters` (paramètres déjà encodés) doivent rester les mêmes d'un rendu à l'autre : pour un autre
 * filtre, donner une autre `key` au composant.
 */
export function usePages<P extends { suivant?: string }, T extends { id: string }>(
  path: string,
  rowsOf: (page: P) => T[],
  host: 'api' | 'iam' = 'api',
  filters = '',
): Pages<T> {
  const [rows, setRows] = useState<T[]>([])
  const [next, setNext] = useState<string | undefined>(undefined)
  const [wanted, setWanted] = useState<{ cursor: string | undefined }>({ cursor: undefined })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<unknown>(null)

  useEffect(() => {
    let live = true
    const { cursor } = wanted
    const query = new URLSearchParams(filters)
    if (cursor !== undefined) query.set('curseur', cursor)
    apiJson<P>(query.size === 0 ? path : `${path}?${query.toString()}`, { host }).then(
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
  }, [path, rowsOf, wanted, host, filters])

  const more = useCallback(() => {
    setLoading(true)
    setError(null)
    setWanted({ cursor: next })
  }, [next])

  const reload = useCallback(() => {
    setLoading(true)
    setError(null)
    setWanted({ cursor: undefined })
  }, [])

  return { rows, loading, error, more: next !== undefined && !loading ? more : undefined, reload }
}
