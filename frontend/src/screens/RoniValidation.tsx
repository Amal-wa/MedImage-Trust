import { useEffect, useId, useState, type FormEvent } from 'react'
import { useParams } from 'react-router'
import { apiJson, apiPath, poll } from '../api/client'
import type { Image } from '../api/types'
import { ErrorNotice } from '../ui/ErrorNotice'
import { ETAT_IMAGE, MOTIF_NON_MARQUABLE } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { PreviewImage } from '../ui/PreviewImage'

/**
 * CU16 : aperçu avec la RONI superposée ; valider, ou refuser avec motif obligatoire (SEC-M02). Le statut
 * « non marquable » est calculé par le serveur et affiché tel quel : aucun bouton ne permet de le forcer
 * (RM05, SEC-D08, SEC-M04).
 */
export function RoniValidation() {
  const { imageId = '' } = useParams()
  const id = useId()
  const [image, setImage] = useState<Image | null>(null)
  const [loadError, setLoadError] = useState<unknown>(null)
  const [overlay, setOverlay] = useState(true)
  const [refusing, setRefusing] = useState(false)
  const [motif, setMotif] = useState('')
  const [motifError, setMotifError] = useState(false)
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<unknown>(null)
  const [done, setDone] = useState<'valider' | 'refuser' | null>(null)

  useEffect(() => {
    let live = true
    poll<Image>(apiPath`/images/${imageId}`, (i) => i.etat === 'analyse_en_cours').then(
      (i) => live && setImage(i),
      (e: unknown) => live && setLoadError(e),
    )
    return () => {
      live = false
    }
  }, [imageId])

  async function decide(decision: 'valider' | 'refuser') {
    setBusy(true)
    setActionError(null)
    try {
      const body = decision === 'valider' ? { decision } : { decision, motif: motif.trim() }
      const updated = await apiJson<Image>(apiPath`/images/${imageId}/decision-roni`, { method: 'POST', json: body })
      setImage(updated)
      setDone(decision)
      setRefusing(false)
    } catch (e) {
      setActionError(e)
    } finally {
      setBusy(false)
    }
  }

  function onRefuse(e: FormEvent) {
    e.preventDefault()
    if (motif.trim().length < 3) {
      setMotifError(true)
      return
    }
    setMotifError(false)
    void decide('refuser')
  }

  if (loadError !== null) return <ErrorNotice error={loadError} />
  if (!image) return <Notice kind="operation">Analyse de l’image en cours…</Notice>

  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Validation de la RONI</h1>
      <p>
        Description : <span data-testid="libelle">{image.libelle ?? '—'}</span> · {image.modalite} · {image.colonnes} ×{' '}
        {image.lignes}
      </p>
      <p>
        État : <strong data-testid="etat-image">{ETAT_IMAGE[image.etat]}</strong>
      </p>
      {image.etat === 'non_marquable' && (
        <Notice kind="avertissement" title="Image non marquable" testId="non-marquable">
          <p>
            Motif : {image.motifNonMarquable ? MOTIF_NON_MARQUABLE[image.motifNonMarquable] : 'non précisé'}
          </p>
          <p>
            Ce statut est calculé par le système et ne peut pas être modifié. En flux clinique, seule une émission en
            mode dégradé (copie non marquée) est possible ; l’export de recherche est refusé.
          </p>
        </Notice>
      )}
      {image.roni && (
        <p>
          RONI proposée : {image.roni.blocs} blocs 8 × 8 (minimum requis : {image.roni.blocsRequis}) — profil{' '}
          {image.roni.versionProfil}
        </p>
      )}
      <div className="field">
        <label>
          <input type="checkbox" checked={overlay} onChange={(e) => setOverlay(e.target.checked)} /> Afficher la RONI
          superposée
        </label>
      </div>
      <PreviewImage
        path={apiPath`/images/${imageId}/apercu`}
        overlayPath={apiPath`/images/${imageId}/roni-masque`}
        showOverlay={overlay}
        alt="Aperçu de l’image avec la zone sans intérêt diagnostique (RONI) proposée"
      />
      {done === 'valider' && <Notice kind="resultat">RONI validée : l’image est marquable.</Notice>}
      {done === 'refuser' && (
        <Notice kind="resultat">Refus enregistré avec son motif : l’image est désormais non marquable.</Notice>
      )}
      {actionError !== null && <ErrorNotice error={actionError} />}
      {image.etat === 'roni_proposee' && !refusing && (
        <div className="actions">
          <button type="button" onClick={() => void decide('valider')} disabled={busy}>
            Valider la RONI
          </button>
          <button type="button" className="danger" onClick={() => setRefusing(true)} disabled={busy}>
            Refuser la RONI
          </button>
        </div>
      )}
      {image.etat === 'roni_proposee' && refusing && (
        <form onSubmit={onRefuse} noValidate>
          <div className="field">
            <label htmlFor={`${id}-motif`}>Motif du refus (obligatoire)</label>
            <textarea
              id={`${id}-motif`}
              value={motif}
              maxLength={500}
              required
              aria-invalid={motifError}
              aria-describedby={motifError ? `${id}-motif-err` : undefined}
              onChange={(e) => setMotif(e.target.value)}
            />
            {motifError && (
              <p id={`${id}-motif-err`} className="field-error">
                Le motif est obligatoire (3 caractères au moins).
              </p>
            )}
          </div>
          <div className="actions">
            <button type="submit" className="danger" disabled={busy}>
              Confirmer le refus
            </button>
            <button type="button" className="secondary" onClick={() => setRefusing(false)}>
              Annuler
            </button>
          </div>
        </form>
      )}
    </section>
  )
}
