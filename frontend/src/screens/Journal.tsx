import { useId, useState, type FormEvent } from 'react'
import { apiJson } from '../api/client'
import type { EvenementAudit, PageJournal, VerificationChaine } from '../api/types'
import { ErrorNotice } from '../ui/ErrorNotice'
import { formatDate } from '../ui/libelles'
import { MorePages } from '../ui/MorePages'
import { Notice } from '../ui/Notice'
import { usePages } from '../ui/usePages'

const evenementsDe = (p: PageJournal<EvenementAudit>) => p.elements

/**
 * CU10 : journal d'audit chaîné, lecture seule (SEC09) : aucune modification ni suppression. La vérification de la
 * chaîne à la demande ne modifie aucune entrée ; son résultat est ajouté au journal.
 */
export function Journal() {
  const id = useId()
  const [type, setType] = useState('')
  const [correlation, setCorrelation] = useState('')
  const [filters, setFilters] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const [check, setCheck] = useState<VerificationChaine | null>(null)
  const [checking, setChecking] = useState(false)
  const [checkError, setCheckError] = useState<unknown>(null)

  function onFilter(e: FormEvent) {
    e.preventDefault()
    const t = type.trim()
    const c = correlation.trim()
    if (t && !/^[A-Z_]{1,40}$/.test(t)) return setProblem('Type d’événement : lettres et « _ » seulement.')
    if (c && !/^[A-Za-z0-9-]{1,64}$/.test(c)) return setProblem('Corrélation : lettres, chiffres et « - » seulement.')
    setProblem(null)
    const q = new URLSearchParams()
    if (t) q.set('type', t)
    if (c) q.set('correlation', c)
    setFilters(q.toString())
  }

  async function verify() {
    setCheckError(null)
    setCheck(null)
    setChecking(true)
    try {
      setCheck(await apiJson<VerificationChaine>('/journal/verification', { method: 'POST' }))
    } catch (e) {
      setCheckError(e)
    } finally {
      setChecking(false)
    }
  }

  return (
    <section aria-labelledby={`${id}-t`}>
      <h1 id={`${id}-t`}>Journal d’audit</h1>
      <p className="hint">Consultation seule.</p>
      <form onSubmit={onFilter} className="inline" noValidate>
        <label htmlFor={`${id}-type`}>Type d’événement</label>
        <input
          id={`${id}-type`}
          value={type}
          placeholder="ex. AUTH_FAILURE"
          onChange={(e) => setType(e.target.value.toUpperCase())}
        />
        <label htmlFor={`${id}-corr`}>Corrélation</label>
        <input id={`${id}-corr`} value={correlation} onChange={(e) => setCorrelation(e.target.value)} />
        <button type="submit" className="secondary">
          Filtrer
        </button>
      </form>
      {problem && <Notice kind="erreur">{problem}</Notice>}
      <div className="actions">
        <button type="button" className="secondary" disabled={checking} onClick={verify}>
          Vérifier l’intégrité de la chaîne
        </button>
      </div>
      {checking && <Notice kind="operation">Vérification en cours…</Notice>}
      {check && (
        <Notice kind={check.valide ? 'resultat' : 'erreur'} title={check.valide ? 'Chaîne intègre' : 'Chaîne rompue'}>
          <p>
            Vérifiée le {formatDate(check.verifieeLe)} : {check.entrees} entrées, {check.ancrages} ancrages.
          </p>
          {check.anomalies.length > 0 && (
            <ul>
              {check.anomalies.map((a, i) => (
                <li key={i}>
                  <code>{a.nature}</code>
                  {a.entree ? `, entrée ${a.entree}` : ''}
                </li>
              ))}
            </ul>
          )}
        </Notice>
      )}
      {checkError !== null && <ErrorNotice error={checkError} />}
      <EventTable key={filters} filters={filters} />
    </section>
  )
}

function EventTable({ filters }: { filters: string }) {
  const journal = usePages('/journal', evenementsDe, 'api', filters)
  return (
    <>
      {journal.rows.length > 0 && (
        <table>
          <caption>Événements, le plus récent d’abord</caption>
          <thead>
            <tr>
              <th scope="col">N°</th>
              <th scope="col">Date (UTC)</th>
              <th scope="col">Type</th>
              <th scope="col">Acteur (pseudonyme)</th>
              <th scope="col">Ressource</th>
              <th scope="col">Résultat</th>
              <th scope="col">Corrélation</th>
            </tr>
          </thead>
          <tbody>
            {journal.rows.map((ev) => (
              <tr key={ev.id}>
                <td>{ev.id}</td>
                <td>{formatDate(ev.horodatage)}</td>
                <td>{ev.type}</td>
                <td>{ev.acteur ?? '—'}</td>
                <td>
                  <code>{ev.ressource ?? '—'}</code>
                </td>
                <td>{ev.resultat}</td>
                <td>
                  <code>{ev.correlationId ?? '—'}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!journal.loading && journal.error === null && journal.rows.length === 0 && <p>Aucun événement.</p>}
      <MorePages pages={journal} label="Afficher plus d’événements" />
    </>
  )
}
