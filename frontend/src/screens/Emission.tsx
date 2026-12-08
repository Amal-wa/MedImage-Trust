import { useId, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router'
import { apiJson, apiPath, poll } from '../api/client'
import type { Destinataire, Emission as EmissionT, Image } from '../api/types'
import { withRecentAuth } from '../auth/reauth'
import { ErrorNotice } from '../ui/ErrorNotice'
import { MOTIF_NON_MARQUABLE } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'
import { EmissionResult, imageLabel } from './emissionCommon'

/**
 * CU03 : émission clinique. Image non marquable : avertissement explicite et confirmation obligatoire du mode
 * dégradé (RM05, SEC-D08) ; le statut lui-même ne peut pas être modifié. Action critique : ré-authentification
 * au-delà de 5 min (SEC02).
 */
export function Emission() {
  const id = useId()
  const [params] = useSearchParams()
  const images = useApi<Image[]>('/images')
  const destinataires = useApi<Destinataire[]>('/destinataires?flux=clinique')
  const [imageId, setImageId] = useState(params.get('image') ?? '')
  const [destId, setDestId] = useState('')
  const [degradeOk, setDegradeOk] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [result, setResult] = useState<EmissionT | null>(null)

  const eligibles =
    images.state.status === 'ok'
      ? images.state.data.filter((i) => i.etat === 'marquable' || i.etat === 'non_marquable')
      : []
  const image = eligibles.find((i) => i.id === imageId)
  const degraded = image?.etat === 'non_marquable'
  const canSubmit = !!image && !!destId && (!degraded || degradeOk) && !busy

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (!canSubmit || !image) return
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const created = await withRecentAuth(() =>
        apiJson<EmissionT>('/emissions', {
          method: 'POST',
          json: { imageId: image.id, destinataireId: destId, modeDegradeAccepte: degraded && degradeOk },
        }),
      )
      setResult(created)
      setResult(await poll<EmissionT>(apiPath`/emissions/${created.id}`, (x) => x.etat === 'en_cours'))
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Émission clinique</h1>
      {images.state.status === 'error' && <ErrorNotice error={images.state.error} />}
      {destinataires.state.status === 'error' && <ErrorNotice error={destinataires.state.error} />}
      <form onSubmit={onSubmit} noValidate>
        <div className="field">
          <label htmlFor={`${id}-img`}>Image</label>
          <select id={`${id}-img`} value={imageId} onChange={(e) => { setImageId(e.target.value); setDegradeOk(false) }}>
            <option value="">— choisir —</option>
            {eligibles.map((i) => (
              <option key={i.id} value={i.id}>
                {imageLabel(i)}
                {i.etat === 'non_marquable' ? ' (non marquable)' : ''}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor={`${id}-dest`}>Destinataire (spécialiste)</label>
          <select id={`${id}-dest`} value={destId} onChange={(e) => setDestId(e.target.value)}>
            <option value="">— choisir —</option>
            {destinataires.state.status === 'ok' &&
              destinataires.state.data.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.libelle} — {d.etablissement}
                </option>
              ))}
          </select>
        </div>
        {degraded && (
          <Notice kind="avertissement" title="Image non marquable : émission en mode dégradé" testId="avertissement-degrade">
            <p>
              Motif : {image.motifNonMarquable ? MOTIF_NON_MARQUABLE[image.motifNonMarquable] : 'non précisé'}.
            </p>
            <p>
              La copie sera transmise <strong>sans aucune marque</strong> : ni preuve d’origine signée, ni lien patient
              chiffré, ni code destinataire. Sa provenance ne pourra pas être vérifiée et une fuite ne pourra pas être
              attribuée. L’émission est journalisée et une alerte est levée.
            </p>
            <label>
              <input type="checkbox" checked={degradeOk} onChange={(e) => setDegradeOk(e.target.checked)} /> Je
              confirme l’émission en mode dégradé, car la disponibilité pour le patient prime.
            </label>
          </Notice>
        )}
        <button type="submit" disabled={!canSubmit}>
          {degraded ? 'Émettre en mode dégradé' : 'Émettre la copie'}
        </button>
      </form>
      {busy && <Notice kind="operation">Régénération, marquage et contrôle de la copie…</Notice>}
      {error !== null && <ErrorNotice error={error} />}
      {result && !busy && <EmissionResult emission={result} />}
    </section>
  )
}
