import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import { apiJson, apiPath } from '../api/client'
import { COMMENTAIRE_MAX, STATUTS, type Alerte, type Qualification, type StatutQualification } from '../api/types'
import { ErrorNotice } from '../ui/ErrorNotice'
import { STATUTS_QUALIFICATION } from '../ui/libelles'

/** Formulaire de qualification de l'alerte choisie (CU10, BF10) : ajoute une qualification, sans toucher au journal. */
export function AlertQualification(props: { alerte: Alerte; onDone: (q: Qualification) => void; onCancel: () => void }) {
  const { alerte, onDone, onCancel } = props
  const id = useId()
  const title = useRef<HTMLHeadingElement>(null)
  const [statut, setStatut] = useState<StatutQualification | ''>('')
  const [commentaire, setCommentaire] = useState('')
  const [statutManquant, setStatutManquant] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const longueur = [...commentaire].length
  const tropLong = longueur > COMMENTAIRE_MAX

  // Le formulaire s'ouvre sous la liste : le clavier et le lecteur d'écran y sont amenés.
  useEffect(() => title.current?.focus(), [])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setStatutManquant(statut === '')
    if (statut === '' || tropLong) return
    setBusy(true)
    setError(null)
    try {
      onDone(
        await apiJson<Qualification>(apiPath`/alertes/${alerte.id}/qualification`, {
          method: 'POST',
          json: commentaire.trim() === '' ? { statut } : { statut, commentaire },
        }),
      )
    } catch (err) {
      setError(err)
      setBusy(false)
    }
  }

  return (
    <form onSubmit={(e) => void onSubmit(e)} noValidate aria-labelledby={`${id}-t`}>
      <h2 id={`${id}-t`} ref={title} tabIndex={-1}>
        Qualifier l’alerte n° {alerte.id} ({alerte.regle})
      </h2>
      <p className="hint">Une nouvelle qualification s’ajoute aux précédentes ; la plus récente fait foi.</p>
      <div className="field">
        <label htmlFor={`${id}-s`}>Statut (obligatoire)</label>
        <select
          id={`${id}-s`}
          value={statut}
          required
          aria-invalid={statutManquant}
          aria-describedby={statutManquant ? `${id}-s-err` : undefined}
          onChange={(e) => {
            setStatut(e.target.value as StatutQualification | '')
            setStatutManquant(false)
          }}
        >
          <option value="">— choisir —</option>
          {STATUTS.map((s) => (
            <option key={s} value={s}>
              {STATUTS_QUALIFICATION[s]}
            </option>
          ))}
        </select>
        {statutManquant && (
          <p id={`${id}-s-err`} className="field-error" role="alert">
            Le statut est obligatoire.
          </p>
        )}
      </div>
      <div className="field">
        <label htmlFor={`${id}-c`}>Commentaire (facultatif)</label>
        <textarea
          id={`${id}-c`}
          value={commentaire}
          aria-invalid={tropLong}
          aria-describedby={tropLong ? `${id}-c-n ${id}-c-err` : `${id}-c-n`}
          onChange={(e) => setCommentaire(e.target.value)}
        />
        <p id={`${id}-c-n`} className="hint" data-testid="compteur">
          {longueur} / {COMMENTAIRE_MAX} caractères
        </p>
        {tropLong && (
          <p id={`${id}-c-err`} className="field-error" role="alert">
            Le commentaire dépasse {COMMENTAIRE_MAX} caractères.
          </p>
        )}
      </div>
      {error !== null && <ErrorNotice error={error} />}
      <div className="actions">
        <button type="submit" disabled={busy}>
          Enregistrer la qualification
        </button>
        <button type="button" className="secondary" disabled={busy} onClick={onCancel}>
          Annuler
        </button>
      </div>
    </form>
  )
}
