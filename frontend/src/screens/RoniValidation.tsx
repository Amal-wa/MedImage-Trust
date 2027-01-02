import { useEffect, useId, useState, type FormEvent } from 'react'
import { useParams } from 'react-router'
import { apiJson, apiPath, poll } from '../api/client'
import { regleCopie, type RegleCopie } from '../api/copieNonMarquee'
import { MOTIFS_REFUS_RONI, type DecisionRoni, type Image, type MotifRefusRoni } from '../api/types'
import { ErrorNotice } from '../ui/ErrorNotice'
import { ETAT_IMAGE, MOTIF_NON_MARQUABLE, MOTIF_REFUS_RONI, imageLabel } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { PreviewImage } from '../ui/PreviewImage'

/** Ce qui reste possible en flux clinique, selon la cause (RM05). */
const COPIE: Record<RegleCopie, string> = {
  permise: 'En flux clinique, une copie non marquée (mode dégradé) est possible, après examen de l’aperçu.',
  reglage: 'En flux clinique, une copie non marquée (mode dégradé) n’est possible que si l’établissement l’autorise, avec une raison.',
  interdite: 'Aucune copie non marquée n’est possible : importez de nouveau l’image.',
}

/**
 * CU16 : aperçu avec la RONI superposée ; valider en attestant qu'aucun texte n'est incrusté, ou refuser avec un motif
 * de la liste fermée (SEC-M02). Annotation incrustée déclarée : aucun aperçu, le serveur le refuse. Le statut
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
  const [attestation, setAttestation] = useState(false)
  const [motif, setMotif] = useState<MotifRefusRoni | ''>('')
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

  async function decide(body: DecisionRoni) {
    setBusy(true)
    setActionError(null)
    try {
      const updated = await apiJson<Image>(apiPath`/images/${imageId}/decision-roni`, { method: 'POST', json: body })
      setImage(updated)
      setDone(body.decision)
      setRefusing(false)
    } catch (e) {
      setActionError(e)
    } finally {
      setBusy(false)
    }
  }

  function onRefuse(e: FormEvent) {
    e.preventDefault()
    if (motif === '') {
      setMotifError(true)
      return
    }
    setMotifError(false)
    void decide({ decision: 'refuser', motif })
  }

  if (loadError !== null) return <ErrorNotice error={loadError} />
  if (!image) return <Notice kind="operation">Analyse de l’image en cours…</Notice>

  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Validation de la RONI</h1>
      <p>
        <span data-testid="image-label">{imageLabel(image)}</span>
      </p>
      <p>
        Identifiant technique : <code data-testid="image-uuid">{image.id}</code>
      </p>
      {image.referenceDossier && (
        <p>
          Référence de dossier : <code data-testid="reference-dossier">{image.referenceDossier}</code>
        </p>
      )}
      <p>
        État : <strong data-testid="etat-image">{ETAT_IMAGE[image.etat]}</strong>
      </p>
      {image.etat === 'non_marquable' && (
        <Notice kind="avertissement" title="Image non marquable" testId="non-marquable">
          <p>
            Motif : {image.motifNonMarquable ? MOTIF_NON_MARQUABLE[image.motifNonMarquable] : 'non précisé'}
          </p>
          <p>
            Ce statut est calculé par le système et ne peut pas être modifié. {COPIE[regleCopie(image.motifNonMarquable)]}{' '}
            L’export de recherche est refusé.
          </p>
        </Notice>
      )}
      {image.roni && (
        <p>
          RONI proposée : {image.roni.blocs} blocs 8 × 8 (minimum requis : {image.roni.blocsRequis}) — profil{' '}
          {image.roni.versionProfil}
        </p>
      )}
      {image.roni && (
        <div className="field">
          <label>
            <input type="checkbox" checked={overlay} onChange={(e) => setOverlay(e.target.checked)} /> Afficher la RONI
            superposée
          </label>
        </div>
      )}
      {image.motifNonMarquable === 'annotation_incrustee' ? (
        <Notice kind="avertissement" testId="apercu-refuse">
          Aucun aperçu : le fichier déclare une annotation incrustée, qui peut contenir l’identité du patient.
        </Notice>
      ) : (
        <PreviewImage
          path={apiPath`/images/${imageId}/apercu`}
          overlayPath={image.roni ? apiPath`/images/${imageId}/roni-masque` : undefined}
          showOverlay={overlay}
          alt="Aperçu de l’image avec la zone sans intérêt diagnostique (RONI) proposée"
        />
      )}
      {done === 'valider' && <Notice kind="resultat">RONI validée : l’image est marquable.</Notice>}
      {done === 'refuser' && (
        <Notice kind="resultat">Refus enregistré avec son motif : l’image est désormais non marquable.</Notice>
      )}
      {actionError !== null && <ErrorNotice error={actionError} />}
      {image.etat === 'roni_proposee' && !refusing && (
        <>
          {image.validationAutrePersonne ? (
            <Notice kind="avertissement" title="Validation par une autre personne" testId="autre-personne">
              Vous avez importé cette image. Votre établissement demande qu’une autre personne valide la RONI ; vous
              pouvez seulement la refuser.
            </Notice>
          ) : (
            <div className="attestation">
              <label>
                <input type="checkbox" checked={attestation} onChange={(e) => setAttestation(e.target.checked)} /> J’atteste
                qu’aucun texte n’est incrusté dans l’image.
              </label>
            </div>
          )}
          <div className="actions">
            {!image.validationAutrePersonne && (
              <button
                type="button"
                onClick={() => void decide({ decision: 'valider', aucunTexteIncruste: true })}
                disabled={busy || !attestation}
              >
                Valider la RONI
              </button>
            )}
            <button type="button" className="danger" onClick={() => setRefusing(true)} disabled={busy}>
              Refuser la RONI
            </button>
          </div>
        </>
      )}
      {image.etat === 'roni_proposee' && refusing && (
        <form onSubmit={onRefuse} noValidate>
          <div className="field">
            <label htmlFor={`${id}-motif`}>Motif du refus (obligatoire)</label>
            <select
              id={`${id}-motif`}
              value={motif}
              required
              aria-invalid={motifError}
              aria-describedby={motifError ? `${id}-motif-err` : undefined}
              onChange={(e) => setMotif(e.target.value as MotifRefusRoni | '')}
            >
              <option value="">— choisir —</option>
              {MOTIFS_REFUS_RONI.map((m) => (
                <option key={m} value={m}>
                  {MOTIF_REFUS_RONI[m]}
                </option>
              ))}
            </select>
            {motifError && (
              <p id={`${id}-motif-err`} className="field-error">
                Le motif est obligatoire.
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
