import type { ReactNode } from 'react'

/**
 * Distinction visuelle (couleur, bordure, pictogramme et titre textuel, pas la couleur seule) entre opérations en
 * cours, résultats, erreurs et avertissements (§7.4, accessibilité).
 */
export type NoticeKind = 'operation' | 'resultat' | 'erreur' | 'avertissement'

const TITLES: Record<NoticeKind, string> = {
  operation: 'Opération en cours',
  resultat: 'Résultat',
  erreur: 'Erreur',
  avertissement: 'Avertissement',
}

const ICONS: Record<NoticeKind, string> = {
  operation: '⏳',
  resultat: '✓',
  erreur: '✕',
  avertissement: '⚠',
}

export function Notice(props: { kind: NoticeKind; title?: string; children?: ReactNode; testId?: string }) {
  const { kind, title, children, testId } = props
  return (
    <section
      className={`notice notice-${kind}`}
      role={kind === 'erreur' ? 'alert' : 'status'}
      data-kind={kind}
      data-testid={testId}
    >
      <p className="notice-title">
        <span className="notice-icon" aria-hidden="true">
          {ICONS[kind]}
        </span>{' '}
        {title ?? TITLES[kind]}
      </p>
      {children !== undefined && <div className="notice-body">{children}</div>}
    </section>
  )
}
