import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { apiBlob, apiPath } from '../api/client'
import type { CopieRecue } from '../api/types'
import { createObjectUrl, revokeObjectUrl } from '../ui/objectUrls'
import { ErrorNotice } from '../ui/ErrorNotice'
import { formatDate } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { PreviewImage } from '../ui/PreviewImage'
import { useApi } from '../ui/useApi'

/**
 * CU15, F11 : aperçu non diagnostique rendu par le serveur ; le téléchargement ne donne que la copie DICOM
 * régénérée. Aucun lien ni bouton vers l'original (RM06, SEC-F05). Une copie d'un autre destinataire répond 404 :
 * affichée comme une ressource introuvable (SEC03).
 */
export function InboxItem() {
  const { emissionId = '' } = useParams()
  const { state } = useApi<CopieRecue>(apiPath`/reception/${emissionId}`)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)

  async function download() {
    setBusy(true)
    setError(null)
    try {
      const blob = await apiBlob(apiPath`/reception/${emissionId}/copie`, 'application/dicom')
      const url = createObjectUrl(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `copie-${emissionId}.dcm`
      a.rel = 'noopener'
      document.body.append(a)
      a.click()
      a.remove()
      setTimeout(() => revokeObjectUrl(url), 0)
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  if (state.status === 'loading') return <Notice kind="operation">Chargement…</Notice>
  if (state.status === 'error') return <ErrorNotice error={state.error} />
  const c = state.data
  return (
    <section aria-labelledby="copie">
      <h1 id="copie">Copie reçue</h1>
      <p>
        De {c.emetteur}, reçue le {formatDate(c.recueLe)} · {c.modalite} · <span data-testid="libelle">{c.libelle ?? '—'}</span>
      </p>
      {c.degradee && (
        <Notice kind="avertissement" title="Copie non marquée">
          Cette copie a été émise en mode dégradé : sa provenance ne peut pas être vérifiée.
        </Notice>
      )}
      <PreviewImage path={apiPath`/reception/${emissionId}/apercu`} alt="Aperçu de la copie reçue" />
      <div className="actions">
        <button type="button" onClick={download} disabled={busy}>
          Télécharger la copie DICOM régénérée
        </button>
        <Link to="/verification">Vérifier une copie</Link>
      </div>
      {busy && <Notice kind="operation">Téléchargement…</Notice>}
      {error !== null && <ErrorNotice error={error} />}
    </section>
  )
}
