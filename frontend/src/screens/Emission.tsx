import { useCallback, useId, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router'
import { apiJson, apiPath } from '../api/client'
import { regleCopie } from '../api/copieNonMarquee'
import { ApiError } from '../api/errors'
import type { Destinataire, Emission as EmissionT, Image, MotifNonMarquee } from '../api/types'
import { withRecentAuth } from '../auth/reauth'
import { ErrorNotice } from '../ui/ErrorNotice'
import { MOTIF_NON_MARQUABLE, MOTIF_NON_MARQUEE } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { PreviewImage } from '../ui/PreviewImage'
import { useApi } from '../ui/useApi'
import { EmissionResult, suivreEmission } from './emissionCommon'
import { ImageSelect } from './ImageSelect'

/**
 * CU03 : émission clinique. Image non marquable : avertissement explicite et confirmation obligatoire du mode
 * dégradé (RM05, SEC-D08) ; le statut lui-même ne peut pas être modifié. Selon la cause (`regleCopie`) : attestation « aucun
 * texte visible » après l'aperçu, ou raison prise dans une liste fermée si l'établissement l'autorise, ou aucune copie. Le
 * serveur contrôle tout. Action critique : ré-authentification
 * au-delà de 5 min (SEC02).
 */
export function Emission() {
  const id = useId()
  const [params] = useSearchParams()
  const destinataires = useApi<Destinataire[]>('/destinataires?flux=clinique')
  const [image, setImage] = useState<Image | null>(null)
  const [destId, setDestId] = useState('')
  const [degradeOk, setDegradeOk] = useState(false)
  const [aucunTexte, setAucunTexte] = useState(false)
  const [apercuVu, setApercuVu] = useState('')
  const [raison, setRaison] = useState<MotifNonMarquee | ''>('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [result, setResult] = useState<EmissionT | null>(null)

  const choisir = useCallback((i: Image | null) => {
    setImage(i)
    setDegradeOk(false)
    setAucunTexte(false)
    setApercuVu('')
    setRaison('')
  }, [])
  const degraded = image?.etat === 'non_marquable'
  const regle = regleCopie(image?.motifNonMarquable)
  const apercu = image ? apiPath`/images/${image.id}/apercu` : ''
  const copieOk = degradeOk && (regle === 'permise' ? aucunTexte : regle === 'reglage' && !!raison)
  const canSubmit = !!image && !!destId && (!degraded || copieOk) && !busy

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
          json: {
            imageId: image.id,
            destinataireId: destId,
            modeDegradeAccepte: degraded && degradeOk,
            ...(degraded && regle === 'reglage' && raison ? { motifNonMarquee: raison } : {}),
            ...(degraded && regle === 'permise' && aucunTexte ? { attestationAucunTexteVisible: true } : {}),
          },
        }),
      )
      setResult(created)
      setResult(await suivreEmission(created.id))
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Émission clinique</h1>
      {destinataires.state.status === 'error' && <ErrorNotice error={destinataires.state.error} />}
      <form onSubmit={onSubmit} noValidate>
        <ImageSelect id={`${id}-img`} value={image} initialId={params.get('image') ?? undefined} onChange={choisir} />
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
        {degraded && regle === 'interdite' && (
          <Notice kind="avertissement" title="Image non marquable : aucune copie possible" testId="copie-interdite">
            <p>
              Motif : {image.motifNonMarquable ? MOTIF_NON_MARQUABLE[image.motifNonMarquable] : 'non précisé'}.
            </p>
            <p>Importez de nouveau l’image : le système refait son analyse et donne une cause à jour.</p>
          </Notice>
        )}
        {degraded && regle !== 'interdite' && (
          <Notice kind="avertissement" title="Image non marquable : émission en mode dégradé" testId="avertissement-degrade">
            <p>
              Motif : {image.motifNonMarquable ? MOTIF_NON_MARQUABLE[image.motifNonMarquable] : 'non précisé'}.
            </p>
            <p>
              La copie sera transmise <strong>sans aucune marque</strong> : ni preuve d’origine signée, ni lien patient
              chiffré, ni code destinataire. Sa provenance ne pourra pas être vérifiée et une fuite ne pourra pas être
              attribuée. L’émission est journalisée et une alerte est levée.
            </p>
            {regle === 'reglage' && (
              <div className="field">
                <p>
                  L’image peut montrer du texte, comme l’identité du patient, et il partirait avec la copie. Cette copie est
                  refusée, sauf si votre établissement l’autorise. Une raison est alors obligatoire.
                </p>
                <label htmlFor={`${id}-raison`}>Raison de l’émission</label>
                <select
                  id={`${id}-raison`}
                  value={raison}
                  onChange={(e) => setRaison(e.target.value as MotifNonMarquee | '')}
                >
                  <option value="">— choisir —</option>
                  {Object.entries(MOTIF_NON_MARQUEE).map(([code, libelle]) => (
                    <option key={code} value={code}>
                      {libelle}
                    </option>
                  ))}
                </select>
              </div>
            )}
            {regle === 'permise' && (
              <>
                <PreviewImage
                  path={apercu}
                  alt="Aperçu de l’image à examiner avant l’attestation"
                  onShown={setApercuVu}
                />
                <div className="attestation">
                  <label>
                    <input
                      type="checkbox"
                      checked={aucunTexte}
                      disabled={apercuVu !== apercu}
                      onChange={(e) => setAucunTexte(e.target.checked)}
                    />{' '}
                    J’atteste avoir regardé l’aperçu : aucun texte n’y est visible.
                  </label>
                </div>
              </>
            )}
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
      {error instanceof ApiError && error.kind === 'rate_limited' && (
        <Notice kind="avertissement" title="La copie n’est pas partie" testId="emission-limitee">
          <p>
            Votre choix est gardé : appuyez de nouveau sur le bouton après ce délai. Si le patient ne peut pas attendre, prévenez
            le destinataire et demandez à un collègue d’émettre la copie. Le responsable sécurité est averti.
          </p>
        </Notice>
      )}
      {result && !busy && <EmissionResult emission={result} />}
    </section>
  )
}
