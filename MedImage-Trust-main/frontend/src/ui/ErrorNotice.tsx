import { ApiError } from '../api/errors'
import { EmptyFileError, FileTooLargeError } from '../api/upload'
import { ReauthCancelled } from '../auth/reauth'
import { Notice } from './Notice'
import { RetryAfter } from './RetryAfter'

/**
 * Affichage d'une erreur (SEC07, SEC-P01) : message générique fixé par la PWA et identifiant de corrélation ; jamais
 * le texte d'une exception, d'une réponse serveur ni une valeur issue d'un fichier DICOM.
 */
export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message
  if (e instanceof FileTooLargeError || e instanceof EmptyFileError || e instanceof ReauthCancelled) return e.message
  return 'Une erreur inattendue est survenue.'
}

export function ErrorNotice({ error, title }: { error: unknown; title?: string }) {
  if (error instanceof ReauthCancelled) {
    return <Notice kind="avertissement" title="Action annulée">{error.message}</Notice>
  }
  const api = error instanceof ApiError ? error : null
  return (
    <Notice kind="erreur" title={title}>
      <p>{errorMessage(error)}</p>
      {api?.kind === 'network' && <p>Le service ou l&apos;un de ses composants ne répond pas.</p>}
      {api?.retryAfter !== undefined && <RetryAfter key={api.retryAfter} seconds={api.retryAfter} />}
      {api?.correlationId && (
        <p className="correlation">
          Identifiant de corrélation : <code data-testid="correlation-id">{api.correlationId}</code>
        </p>
      )}
    </Notice>
  )
}
