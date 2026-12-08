import { useEffect, useId, useState, type FormEvent } from 'react'
import { apiJson, apiPath } from '../api/client'
import type { ClePublique, NouvelleCle, UsageCle } from '../api/types'
import { base64UrlToBytes } from '../auth/claims'
import { withRecentAuth } from '../auth/reauth'
import { ErrorNotice } from '../ui/ErrorNotice'
import { formatDate } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'

const USAGES: Record<UsageCle, string> = { signature_w: 'Signature de la preuve W', ancrage_journal: 'Ancrage du journal' }
const STATUTS: Record<ClePublique['statut'], string> = {
  active: 'active',
  expiree: 'expirée',
  revoquee: 'révoquée',
  remplacee: 'remplacée',
}

/** Empreinte SHA-256 d'une clé publique Ed25519 (32 octets en base64url), groupée par 4, pour comparaison hors ligne. */
export async function keyFingerprint(publicKey: string): Promise<string | null> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(publicKey)) return null
  const bytes = base64UrlToBytes(publicKey)
  if (bytes.length !== 32) return null
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  const hex = Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('')
  return hex.match(/.{4}/g)?.join(' ') ?? hex
}

function Fingerprint({ value }: { value: string }) {
  const [fp, setFp] = useState<{ v: string; fp: string | null } | null>(null)
  useEffect(() => {
    let live = true
    void keyFingerprint(value).then((f) => live && setFp({ v: value, fp: f }))
    return () => {
      live = false
    }
  }, [value])
  const cur = fp?.v === value ? fp.fp : undefined
  return <code className="fingerprint">{cur === undefined ? '…' : (cur ?? 'clé invalide')}</code>
}

/**
 * CU17 : registre des clés publiques, géré par le seul responsable sécurité (SEC-K05). La PWA ne manipule que des
 * clés publiques : aucune clé privée ni secrète n'est reçue ni affichée (SEC-K04). Actions critiques (SEC02).
 */
export function Keys() {
  const { state, reload } = useApi<ClePublique[]>('/cles')
  return (
    <section aria-labelledby="cles">
      <h1 id="cles">Registre des clés publiques</h1>
      {state.status === 'loading' && <Notice kind="operation">Chargement…</Notice>}
      {state.status === 'error' && <ErrorNotice error={state.error} />}
      {state.status === 'ok' && (
        <table>
          <caption>Clés publiques des établissements</caption>
          <thead>
            <tr>
              <th scope="col">kid</th>
              <th scope="col">Établissement</th>
              <th scope="col">Usage</th>
              <th scope="col">Validité</th>
              <th scope="col">Statut</th>
              <th scope="col">Empreinte SHA-256</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {state.data.map((k) => (
              <tr key={k.kid}>
                <td>
                  <code>{k.kid}</code>
                </td>
                <td>{k.etablissement}</td>
                <td>{USAGES[k.usage] ?? k.usage}</td>
                <td>
                  du {formatDate(k.valideDu)}
                  {k.valideAu ? ` au ${formatDate(k.valideAu)}` : ''}
                </td>
                <td>
                  {STATUTS[k.statut] ?? k.statut}
                  {k.revoqueeLe ? ` le ${formatDate(k.revoqueeLe)}` : ''}
                </td>
                <td>
                  <Fingerprint value={k.clePublique} />
                </td>
                <td>{k.statut === 'active' && <KeyActions cle={k} onDone={reload} />}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <KeyForm title="Enregistrer une clé publique" onDone={reload} />
    </section>
  )
}

function KeyActions({ cle, onDone }: { cle: ClePublique; onDone: () => void }) {
  const id = useId()
  const [mode, setMode] = useState<'none' | 'renew' | 'revoke'>('none')
  const [date, setDate] = useState('')
  const [motif, setMotif] = useState('')
  const [error, setError] = useState<unknown>(null)
  const [problem, setProblem] = useState<string | null>(null)

  async function revoke(e: FormEvent) {
    e.preventDefault()
    const t = Date.parse(date)
    if (Number.isNaN(t) || motif.trim().length < 3) return setProblem('Date et motif (3 caractères au moins) requis.')
    setProblem(null)
    try {
      await withRecentAuth(() =>
        apiJson(apiPath`/cles/${cle.kid}/revocation`, {
          method: 'POST',
          json: { revoqueeLe: new Date(t).toISOString(), motif: motif.trim() },
        }),
      )
      setMode('none')
      onDone()
    } catch (err) {
      setError(err)
    }
  }

  if (mode === 'renew') {
    return <KeyForm title={`Renouveler ${cle.kid}`} renewOf={cle} onDone={() => { setMode('none'); onDone() }} />
  }
  if (mode === 'revoke') {
    return (
      <form onSubmit={revoke} noValidate>
        <div className="field">
          <label htmlFor={`${id}-d`}>Date de révocation</label>
          <input id={`${id}-d`} type="datetime-local" value={date} onChange={(e) => setDate(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={`${id}-m`}>Motif</label>
          <input id={`${id}-m`} value={motif} maxLength={500} onChange={(e) => setMotif(e.target.value)} />
        </div>
        {problem && <Notice kind="erreur">{problem}</Notice>}
        {error !== null && <ErrorNotice error={error} />}
        <button type="submit" className="danger">
          Révoquer
        </button>{' '}
        <button type="button" className="secondary" onClick={() => setMode('none')}>
          Annuler
        </button>
      </form>
    )
  }
  return (
    <>
      <button type="button" className="secondary" onClick={() => setMode('renew')}>
        Renouveler
      </button>{' '}
      <button type="button" className="danger" onClick={() => setMode('revoke')}>
        Révoquer
      </button>
    </>
  )
}

function KeyForm(props: { title: string; renewOf?: ClePublique; onDone: () => void }) {
  const id = useId()
  const [kid, setKid] = useState('')
  const [etablissement, setEtablissement] = useState(props.renewOf?.etablissement ?? '')
  const [usage, setUsage] = useState<UsageCle>(props.renewOf?.usage ?? 'signature_w')
  const [cle, setCle] = useState('')
  const [valideDu, setValideDu] = useState('')
  const [compared, setCompared] = useState(false)
  const [problem, setProblem] = useState<string | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [done, setDone] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setDone(false)
    const t = Date.parse(valideDu)
    if (!/^[A-Za-z0-9._:-]{1,64}$/.test(kid)) return setProblem('kid invalide.')
    if (!etablissement.trim()) return setProblem('Établissement requis.')
    if ((await keyFingerprint(cle.trim())) === null) return setProblem('Clé publique Ed25519 invalide (32 octets en base64url).')
    if (Number.isNaN(t)) return setProblem('Date de début de validité requise.')
    if (!compared) return setProblem('Confirmez la comparaison de l’empreinte avec celle remise hors ligne.')
    setProblem(null)
    setError(null)
    const body: NouvelleCle = {
      kid,
      etablissement: etablissement.trim(),
      usage,
      clePublique: cle.trim(),
      valideDu: new Date(t).toISOString(),
    }
    const path = props.renewOf ? apiPath`/cles/${props.renewOf.kid}/renouvellement` : '/cles'
    try {
      await withRecentAuth(() => apiJson(path, { method: 'POST', json: body }))
      setDone(true)
      setKid('')
      setCle('')
      setCompared(false)
      props.onDone()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate aria-labelledby={`${id}-t`}>
      <h2 id={`${id}-t`}>{props.title}</h2>
      <div className="field">
        <label htmlFor={`${id}-kid`}>{props.renewOf ? 'Nouveau kid' : 'kid'}</label>
        <input id={`${id}-kid`} value={kid} onChange={(e) => setKid(e.target.value)} />
      </div>
      <div className="field">
        <label htmlFor={`${id}-etab`}>Établissement</label>
        <input
          id={`${id}-etab`}
          value={etablissement}
          disabled={!!props.renewOf}
          onChange={(e) => setEtablissement(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor={`${id}-usage`}>Usage</label>
        <select
          id={`${id}-usage`}
          value={usage}
          disabled={!!props.renewOf}
          onChange={(e) => setUsage(e.target.value as UsageCle)}
        >
          {(Object.keys(USAGES) as UsageCle[]).map((u) => (
            <option key={u} value={u}>
              {USAGES[u]}
            </option>
          ))}
        </select>
      </div>
      <div className="field">
        <label htmlFor={`${id}-cle`}>Clé publique Ed25519 (base64url)</label>
        <input id={`${id}-cle`} value={cle} spellCheck={false} onChange={(e) => setCle(e.target.value)} />
        {cle.trim() && (
          <p className="hint">
            Empreinte SHA-256 : <Fingerprint value={cle.trim()} />
          </p>
        )}
      </div>
      <div className="field">
        <label htmlFor={`${id}-du`}>Valide à partir du</label>
        <input id={`${id}-du`} type="datetime-local" value={valideDu} onChange={(e) => setValideDu(e.target.value)} />
      </div>
      <label>
        <input type="checkbox" checked={compared} onChange={(e) => setCompared(e.target.checked)} /> J’ai comparé
        l’empreinte avec celle remise hors ligne par l’établissement.
      </label>
      {problem && <Notice kind="erreur">{problem}</Notice>}
      {error !== null && <ErrorNotice error={error} />}
      {done && <Notice kind="resultat">Clé enregistrée. La modification est journalisée et notifiée.</Notice>}
      <div className="actions">
        <button type="submit">{props.renewOf ? 'Renouveler' : 'Enregistrer'}</button>
      </div>
    </form>
  )
}
