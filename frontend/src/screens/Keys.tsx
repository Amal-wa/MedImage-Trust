import { useEffect, useId, useState, type FormEvent } from 'react'
import { apiJson, apiPath } from '../api/client'
import type { ClePublique, MotifRevocation, UsageCle } from '../api/types'
import { base64UrlToBytes } from '../auth/claims'
import { withRecentAuth } from '../auth/reauth'
import { ErrorNotice } from '../ui/ErrorNotice'
import { formatDate } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'

const USAGES: Record<UsageCle, string> = { signature_w: 'Signature de la preuve W', ancrage_journal: 'Ancrage du journal' }
const STATUTS: Record<ClePublique['statut'], string> = {
  active: 'active',
  revoquee: 'révoquée',
  remplacee: 'remplacée',
}

const MOTIFS: Record<MotifRevocation, string> = {
  compromission: 'clé peut-être connue d’un tiers',
  perte_de_controle: 'perte de contrôle du serveur ou de l’export',
  erreur_enregistrement: 'erreur d’enregistrement',
  autre: 'autre motif',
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
 * CU17 : registre des clés publiques, géré par le seul responsable sécurité (SEC-K05). Le serveur tire lui-même chaque
 * clé : la PWA n'en envoie aucune et n'affiche que des clés publiques (SEC-K04). Actions critiques (SEC02).
 */
export function Keys() {
  const { state, reload } = useApi<ClePublique[]>('/cles')
  const [created, setCreated] = useState<number | null>(null)
  const onCreated = (kid: number) => {
    setCreated(kid)
    reload()
  }
  return (
    <section aria-labelledby="cles">
      <h1 id="cles">Registre des clés publiques</h1>
      {created !== null && (
        <Notice kind="avertissement" title={`Clé ${created} créée et active`}>
          Demandez maintenant à l’administrateur du serveur un nouvel export hors ligne des clés. Sans cet export, la perte du
          serveur rendrait illisibles les images importées avec cette clé.
        </Notice>
      )}
      {state.status === 'loading' && <Notice kind="operation">Chargement…</Notice>}
      {state.status === 'error' && <ErrorNotice error={state.error} />}
      {state.status === 'ok' && (
        <>
          {!state.data.some((k) => k.statut === 'active') && (
            <Notice kind="avertissement" title="Aucune clé active">
              <p>L’import et l’émission sont arrêtés jusqu’à la création d’une clé.</p>
              <NewKey onCreated={onCreated} />
            </Notice>
          )}
          <table>
            <caption>Clés publiques de l’établissement</caption>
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
                <tr key={`${k.kid}-${k.usage}`}>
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
                    {k.motif ? ` (${MOTIFS[k.motif] ?? k.motif})` : ''}
                  </td>
                  <td>
                    <Fingerprint value={k.clePublique} />
                  </td>
                  <td>
                    {k.usage === 'signature_w' && k.statut !== 'revoquee' && (
                      <KeyActions cle={k} onCreated={onCreated} onRevoked={reload} />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="hint">Un kid porte deux clés. Le renouvellement et la révocation valent toujours pour les deux.</p>
        </>
      )}
    </section>
  )
}

function NewKey({ onCreated }: { onCreated: (kid: number) => void }) {
  const [error, setError] = useState<unknown>(null)
  const [sending, setSending] = useState(false)

  async function create() {
    setError(null)
    setSending(true)
    try {
      onCreated((await withRecentAuth(() => apiJson<{ kid: number }>('/cles', { method: 'POST' }))).kid)
    } catch (err) {
      setError(err)
    } finally {
      setSending(false)
    }
  }

  return (
    <>
      <button type="button" disabled={sending} onClick={create}>
        Créer une clé
      </button>
      {error !== null && <ErrorNotice error={error} />}
    </>
  )
}

function KeyActions(props: { cle: ClePublique; onCreated: (kid: number) => void; onRevoked: () => void }) {
  const { cle, onCreated, onRevoked } = props
  const id = useId()
  const [mode, setMode] = useState<'none' | 'renew' | 'revoke'>('none')
  const [motif, setMotif] = useState<MotifRevocation | ''>('')
  const [problem, setProblem] = useState<string | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [sending, setSending] = useState(false)

  async function send(e: FormEvent) {
    e.preventDefault()
    if (mode === 'revoke' && !motif) return setProblem('Choisissez un motif.')
    setProblem(null)
    setError(null)
    setSending(true)
    try {
      if (mode === 'renew') {
        const path = apiPath`/cles/${String(cle.kid)}/renouvellement`
        const { kid } = await withRecentAuth(() => apiJson<{ kid: number }>(path, { method: 'POST' }))
        setMode('none')
        onCreated(kid)
      } else {
        const path = apiPath`/cles/${String(cle.kid)}/revocation`
        await withRecentAuth(() => apiJson<{ kid: number }>(path, { method: 'POST', json: { motif } }))
        setMode('none')
        onRevoked()
      }
    } catch (err) {
      setError(err)
    } finally {
      setSending(false)
    }
  }

  if (mode === 'none') {
    return (
      <>
        {cle.statut === 'active' && (
          <>
            <button type="button" className="secondary" onClick={() => setMode('renew')}>
              Renouveler
            </button>{' '}
          </>
        )}
        <button type="button" className="danger" onClick={() => setMode('revoke')}>
          Révoquer
        </button>
      </>
    )
  }
  return (
    <form onSubmit={send} noValidate>
      {mode === 'renew' ? (
        <p>Une nouvelle clé remplacera la clé {cle.kid}. Les copies déjà émises restent vérifiables.</p>
      ) : (
        <>
          <p>
            Révocation immédiate et définitive de la clé {cle.kid}.
            {cle.statut === 'active' && ' L’import et l’émission s’arrêteront jusqu’à la création d’une nouvelle clé.'}
          </p>
          <div className="field">
            <label htmlFor={`${id}-m`}>Motif</label>
            <select id={`${id}-m`} value={motif} onChange={(e) => setMotif(e.target.value as MotifRevocation | '')}>
              <option value="">Choisir…</option>
              {(Object.keys(MOTIFS) as MotifRevocation[]).map((m) => (
                <option key={m} value={m}>
                  {MOTIFS[m]}
                </option>
              ))}
            </select>
          </div>
        </>
      )}
      {problem && <Notice kind="erreur">{problem}</Notice>}
      {error !== null && <ErrorNotice error={error} />}
      <button type="submit" className={mode === 'revoke' ? 'danger' : undefined} disabled={sending}>
        {mode === 'renew' ? 'Confirmer le renouvellement' : 'Confirmer la révocation'}
      </button>{' '}
      <button type="button" className="secondary" disabled={sending} onClick={() => setMode('none')}>
        Annuler
      </button>
    </form>
  )
}
