import { ErrorNotice } from './ErrorNotice'
import { Notice } from './Notice'
import type { Pages } from './usePages'

/** Fin d'une liste paginée : lecture en cours, erreur, ou bouton vers la suite. */
export function MorePages<T>({ pages, label }: { pages: Pages<T>; label: string }) {
  return (
    <>
      {pages.loading && <Notice kind="operation">Chargement…</Notice>}
      {pages.error !== null && <ErrorNotice error={pages.error} />}
      {pages.more && (
        <button type="button" className="secondary" onClick={pages.more}>
          {label}
        </button>
      )}
    </>
  )
}
