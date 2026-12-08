import { useId, useState, type FormEvent } from 'react'
import { apiJson, apiPath } from '../api/client'
import { ROLES, type Compte, type Parametre, type Role } from '../api/types'
import { withRecentAuth } from '../auth/reauth'
import { ErrorNotice } from '../ui/ErrorNotice'
import { ROLE_LABELS } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'

/** SEC10 : un même compte ne cumule pas administrateur et responsable sécurité (contrôle aussi côté serveur). */
export function rolesProblem(roles: readonly Role[]): string | null {
  if (roles.length === 0) return 'Choisissez au moins un rôle.'
  if (roles.includes('administrateur') && roles.includes('responsable_securite')) {
    return 'Les rôles administrateur et responsable sécurité ne peuvent pas être cumulés.'
  }
  return null
}

/**
 * CU09 : comptes, rôles et paramètres. Aucun accès aux images, aux clés ni au journal depuis cet écran (SEC10).
 * Modifications : action critique (SEC02) ; changement de privilège notifié par le serveur au responsable sécurité.
 */
export function Admin() {
  const comptes = useApi<Compte[]>('/admin/comptes')
  const parametres = useApi<Parametre[]>('/admin/parametres')
  return (
    <section aria-labelledby="admin">
      <h1 id="admin">Administration</h1>
      <h2>Comptes et rôles</h2>
      {comptes.state.status === 'error' && <ErrorNotice error={comptes.state.error} />}
      {comptes.state.status === 'ok' && (
        <table>
          <caption>Comptes de l’établissement</caption>
          <thead>
            <tr>
              <th scope="col">Identifiant</th>
              <th scope="col">Rôles</th>
              <th scope="col">Unité</th>
              <th scope="col">Actif</th>
              <th scope="col">Modifier</th>
            </tr>
          </thead>
          <tbody>
            {comptes.state.data.map((c) => (
              <CompteRow key={c.id} compte={c} onSaved={comptes.reload} />
            ))}
          </tbody>
        </table>
      )}
      <NewAccount onCreated={comptes.reload} />
      <h2>Paramètres</h2>
      {parametres.state.status === 'error' && <ErrorNotice error={parametres.state.error} />}
      {parametres.state.status === 'ok' &&
        parametres.state.data.map((p) => <ParamEditor key={p.cle} param={p} onSaved={parametres.reload} />)}
    </section>
  )
}

function RoleChoice(props: { value: readonly Role[]; onChange: (r: Role[]) => void; legend: string }) {
  return (
    <fieldset className="field roles">
      <legend>{props.legend}</legend>
      {ROLES.map((r) => (
        <label key={r}>
          <input
            type="checkbox"
            checked={props.value.includes(r)}
            onChange={(e) =>
              props.onChange(e.target.checked ? [...props.value, r] : props.value.filter((x) => x !== r))
            }
          />{' '}
          {ROLE_LABELS[r]}
        </label>
      ))}
    </fieldset>
  )
}

function CompteRow({ compte, onSaved }: { compte: Compte; onSaved: () => void }) {
  const [editing, setEditing] = useState(false)
  const [roles, setRoles] = useState<Role[]>(compte.roles)
  const [actif, setActif] = useState(compte.actif)
  const [error, setError] = useState<unknown>(null)
  const [problem, setProblem] = useState<string | null>(null)

  async function save() {
    const p = rolesProblem(roles)
    setProblem(p)
    if (p) return
    setError(null)
    try {
      await withRecentAuth(() =>
        apiJson<Compte>(apiPath`/admin/comptes/${compte.id}`, { method: 'PATCH', json: { roles, actif } }),
      )
      setEditing(false)
      onSaved()
    } catch (e) {
      setError(e)
    }
  }

  return (
    <tr>
      <td>{compte.identifiant}</td>
      <td>
        {editing ? (
          <RoleChoice value={roles} onChange={setRoles} legend={`Rôles de ${compte.identifiant}`} />
        ) : (
          compte.roles.map((r) => ROLE_LABELS[r]).join(', ')
        )}
        {problem && <Notice kind="erreur">{problem}</Notice>}
        {error !== null && <ErrorNotice error={error} />}
      </td>
      <td>{compte.etab ?? '—'}</td>
      <td>
        {editing ? (
          <label>
            <input type="checkbox" checked={actif} onChange={(e) => setActif(e.target.checked)} /> actif
          </label>
        ) : compte.actif ? (
          'oui'
        ) : (
          'non'
        )}
      </td>
      <td>
        {editing ? (
          <>
            <button type="button" onClick={save}>
              Enregistrer
            </button>{' '}
            <button type="button" className="secondary" onClick={() => setEditing(false)}>
              Annuler
            </button>
          </>
        ) : (
          <button type="button" className="secondary" onClick={() => setEditing(true)}>
            Modifier
          </button>
        )}
      </td>
    </tr>
  )
}

function NewAccount({ onCreated }: { onCreated: () => void }) {
  const id = useId()
  const [identifiant, setIdentifiant] = useState('')
  const [etab, setEtab] = useState('')
  const [roles, setRoles] = useState<Role[]>([])
  const [problem, setProblem] = useState<string | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [created, setCreated] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setCreated(false)
    const p = !/^[a-z0-9._-]{3,64}$/.test(identifiant)
      ? 'Identifiant : 3 à 64 caractères parmi a-z, 0-9, point, tiret, souligné.'
      : rolesProblem(roles)
    setProblem(p)
    if (p) return
    setError(null)
    try {
      await withRecentAuth(() =>
        apiJson<Compte>('/admin/comptes', {
          method: 'POST',
          json: etab ? { identifiant, roles, etab } : { identifiant, roles },
        }),
      )
      setCreated(true)
      setIdentifiant('')
      setRoles([])
      onCreated()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate aria-labelledby={`${id}-t`}>
      <h3 id={`${id}-t`}>Créer un compte</h3>
      <div className="field">
        <label htmlFor={`${id}-ident`}>Identifiant</label>
        <input id={`${id}-ident`} value={identifiant} onChange={(e) => setIdentifiant(e.target.value)} />
      </div>
      <div className="field">
        <label htmlFor={`${id}-etab`}>Unité (facultatif)</label>
        <input id={`${id}-etab`} value={etab} maxLength={32} onChange={(e) => setEtab(e.target.value)} />
      </div>
      <RoleChoice value={roles} onChange={setRoles} legend="Rôles" />
      <p className="hint">Le mot de passe initial et l’enrôlement TOTP se font hors de la PWA (outil create-account).</p>
      {problem && <Notice kind="erreur">{problem}</Notice>}
      {error !== null && <ErrorNotice error={error} />}
      {created && <Notice kind="resultat">Compte créé. Le responsable sécurité est notifié.</Notice>}
      <button type="submit">Créer le compte</button>
    </form>
  )
}

function ParamEditor({ param, onSaved }: { param: Parametre; onSaved: () => void }) {
  const id = useId()
  const [valeur, setValeur] = useState(param.valeur)
  const [error, setError] = useState<unknown>(null)
  const [saved, setSaved] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setSaved(false)
    try {
      await withRecentAuth(() =>
        apiJson<Parametre>(apiPath`/admin/parametres/${param.cle}`, { method: 'PUT', json: { valeur } }),
      )
      setSaved(true)
      onSaved()
    } catch (err) {
      setError(err)
    }
  }

  return (
    <form onSubmit={onSubmit} className="inline">
      <label htmlFor={`${id}-v`}>
        <code>{param.cle}</code>
        {param.description ? ` — ${param.description}` : ''}
      </label>
      <input id={`${id}-v`} value={valeur} maxLength={256} onChange={(e) => setValeur(e.target.value)} />
      <button type="submit" className="secondary">
        Enregistrer
      </button>
      {saved && <span className="tag tag-ok">enregistré</span>}
      {error !== null && <ErrorNotice error={error} />}
    </form>
  )
}
