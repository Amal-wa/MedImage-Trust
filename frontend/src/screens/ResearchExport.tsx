import { useId, useState, type FormEvent } from 'react'
import { apiJson, apiPath, poll } from '../api/client'
import type { Destinataire, Emission, Image, Protocole } from '../api/types'
import { withRecentAuth } from '../auth/reauth'
import { ErrorNotice } from '../ui/ErrorNotice'
import { MOTIF_NON_MARQUABLE } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { PreviewImage } from '../ui/PreviewImage'
import { useApi } from '../ui/useApi'
import { EmissionResult, imageLabel } from './emissionCommon'

/**
 * CU04 : export de recherche. Attestation « aucun identifiant incrusté » obligatoire, après examen de l'aperçu
 * (RM08, SEC-M05) ; image non marquable : export désactivé avec explication (RM05, SEC-D08) ; nettoyage de l'en-tête
 * par le serveur (SEC-D06). Action critique (SEC02).
 */
export function ResearchExport() {
  const id = useId()
  const images = useApi<Image[]>('/images')
  const labos = useApi<Destinataire[]>('/destinataires?flux=recherche')
  const protocoles = useApi<Protocole[]>('/protocoles')
  const [imageId, setImageId] = useState('')
  const [laboId, setLaboId] = useState('')
  const [protocoleId, setProtocoleId] = useState('')
  const [attestation, setAttestation] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [result, setResult] = useState<Emission | null>(null)

  const choix =
    images.state.status === 'ok'
      ? images.state.data.filter((i) => i.etat === 'marquable' || i.etat === 'non_marquable')
      : []
  const image = choix.find((i) => i.id === imageId)
  const nonMarquable = image?.etat === 'non_marquable'
  const protos = protocoles.state.status === 'ok' ? protocoles.state.data.filter((p) => p.laboratoireId === laboId) : []
  const protocole = protos.find((p) => p.id === protocoleId)
  const blocked = !image || nonMarquable || !laboId || !protocole || !attestation || busy

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    if (blocked || !image || !protocole) return
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const created = await withRecentAuth(() =>
        apiJson<Emission>('/exports-recherche', {
          method: 'POST',
          json: {
            imageId: image.id,
            laboratoireId: laboId,
            protocoleId: protocole.id,
            attestationAucunIdentifiantIncruste: true,
          },
        }),
      )
      setResult(await poll<Emission>(apiPath`/emissions/${created.id}`, (x) => x.etat === 'en_cours'))
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Export de recherche</h1>
      {[images.state, labos.state, protocoles.state].map((s, i) =>
        s.status === 'error' ? <ErrorNotice key={i} error={s.error} /> : null,
      )}
      <form onSubmit={onSubmit} noValidate>
        <div className="field">
          <label htmlFor={`${id}-img`}>Image</label>
          <select
            id={`${id}-img`}
            value={imageId}
            onChange={(e) => {
              setImageId(e.target.value)
              setAttestation(false)
            }}
          >
            <option value="">— choisir —</option>
            {choix.map((i) => (
              <option key={i.id} value={i.id}>
                {imageLabel(i)}
                {i.etat === 'non_marquable' ? ' (non marquable)' : ''}
              </option>
            ))}
          </select>
        </div>
        {nonMarquable && (
          <Notice kind="avertissement" title="Export impossible : image non marquable" testId="export-desactive">
            <p>
              Motif : {image.motifNonMarquable ? MOTIF_NON_MARQUABLE[image.motifNonMarquable] : 'non précisé'}.
            </p>
            <p>
              Une copie de recherche doit porter ses marques (preuve d’origine et code destinataire) : le mode dégradé
              est réservé au flux clinique. L’export de cette image est donc refusé.
            </p>
          </Notice>
        )}
        <div className="field">
          <label htmlFor={`${id}-labo`}>Laboratoire</label>
          <select
            id={`${id}-labo`}
            value={laboId}
            onChange={(e) => {
              setLaboId(e.target.value)
              setProtocoleId('')
            }}
          >
            <option value="">— choisir —</option>
            {labos.state.status === 'ok' &&
              labos.state.data.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.libelle} — {d.etablissement}
                </option>
              ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor={`${id}-proto`}>Protocole</label>
          <select id={`${id}-proto`} value={protocoleId} onChange={(e) => setProtocoleId(e.target.value)}>
            <option value="">— choisir —</option>
            {protos.map((p) => (
              <option key={p.id} value={p.id}>
                {p.libelle}
              </option>
            ))}
          </select>
          {protocole && (
            <p className="hint">
              {protocole.jetonAutorise
                ? 'Ce protocole autorise la conservation du jeton de liaison chiffré.'
                : 'Ce protocole n’autorise pas le jeton de liaison : la copie n’en portera pas.'}
            </p>
          )}
        </div>
        {image && !nonMarquable && (
          <>
            <PreviewImage
              path={apiPath`/images/${image.id}/apercu`}
              alt="Aperçu de l’image à examiner avant l’attestation"
            />
            <fieldset className="field attestation">
              <legend>Attestation obligatoire</legend>
              <label>
                <input type="checkbox" checked={attestation} onChange={(e) => setAttestation(e.target.checked)} />{' '}
                J’atteste avoir examiné l’aperçu : aucun identifiant n’est incrusté dans l’image (texte, overlay).
              </label>
            </fieldset>
          </>
        )}
        {!attestation && image && !nonMarquable && (
          <p className="hint" data-testid="attestation-requise">
            Sans attestation, l’export est bloqué.
          </p>
        )}
        <button type="submit" disabled={blocked}>
          Exporter vers le laboratoire
        </button>
      </form>
      {busy && <Notice kind="operation">Nettoyage de l’en-tête, régénération et marquage de la copie…</Notice>}
      {error !== null && <ErrorNotice error={error} />}
      {result && !busy && <EmissionResult emission={result} />}
    </section>
  )
}
