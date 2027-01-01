import { useCallback, useId, useState, type FormEvent } from 'react'
import { apiJson, apiPath } from '../api/client'
import { ROLES, type Compte, type CompteEtCode, type PageComptes, type Parametre, type Role } from '../api/types'
import { LOGIN_RULE } from '../auth/credentials'
import { withRecentAuth } from '../auth/reauth'
import { useSession } from '../auth/useSession'
import { ErrorNotice } from '../ui/ErrorNotice'
import { formatDate, ROLE_LABELS } from '../ui/libelles'
import { MorePages } from '../ui/MorePages'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'
import { usePages } from '../ui/usePages'

/** SEC10, MT30 : un administrateur n'a aucun autre rôle (contrôle aussi côté serveur et en base). */
export function rolesProblem(roles: readonly Role[]): string | null {
  if (roles.length === 0) return 'Choisissez au moins un rôle.'
  if (roles.includes('administrateur') && roles.length > 1) return 'Un administrateur ne peut avoir aucun autre rôle.'
  return null
}

/** Même format qu'iam et que le contrat. */
const UNITE = /^[A-Za-z0-9._:-]{1,32}$/

const ETATS: Record<Compte['etat'], string> = { a_activer: 'à activer', actif: 'actif', desactive: 'désactivé' }

const comptesDe = (p: PageComptes) => p.comptes

/**
 * CU09 : comptes, rôles et paramètres. Aucun accès aux images, aux clés ni au journal depuis cet écran (SEC10). Comptes :
 * hôte iam. Toute modification est une action critique (SEC02), journalisée par le serveur. L'administrateur ne choisit ni ne
 * voit aucun mot de passe : il remet au titulaire un code d'activation à usage unique, montré une seule fois.
 */
export function Admin() {
  const comptes = usePages<PageComptes, Compte>('/admin/comptes', comptesDe, 'iam')
  const parametres = useApi<Parametre[]>('/admin/parametres')
  const session = useSession()
  const [emis, setEmis] = useState<CompteEtCode | null>(null)
  const { reload } = comptes
  const onIssued = useCallback(
    (c: CompteEtCode) => {
      setEmis(c)
      reload()
    },
    [reload],
  )
  return (
    <section aria-labelledby="admin">
      <h1 id="admin">Administration</h1>
      <h2>Comptes et rôles</h2>
      {emis && <CodeActivation emis={emis} onClose={() => setEmis(null)} />}
      {comptes.rows.length > 0 && (
        <table>
          <caption>Comptes de l’établissement</caption>
          <thead>
            <tr>
              <th scope="col">Identifiant</th>
              <th scope="col">Rôles</th>
              <th scope="col">Unité</th>
              <th scope="col">État</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {comptes.rows.map((c) => (
              <CompteRow
                key={c.id}
                compte={c}
                own={c.id === session?.claims.sub}
                onSaved={reload}
                onIssued={onIssued}
              />
            ))}
          </tbody>
        </table>
      )}
      <MorePages pages={comptes} label="Afficher plus de comptes" />
      <NewAccount onIssued={onIssued} />
      <h2>Paramètres</h2>
      {parametres.state.status === 'error' && <ErrorNotice error={parametres.state.error} />}
      {parametres.state.status === 'ok' &&
        parametres.state.data.map((p) => <ParamEditor key={p.cle} param={p} onSaved={parametres.reload} />)}
    </section>
  )
}

/** Code montré une seule fois : le serveur n'en garde que le condensat. */
function CodeActivation({ emis, onClose }: { emis: CompteEtCode; onClose: () => void }) {
  return (
    <Notice kind="resultat" title={`Code d’activation de ${emis.compte.identifiant}`} testId="code-activation">
      <p>
        <code>{emis.codeActivation}</code>
      </p>
      <p>
        Valable jusqu’au {formatDate(emis.expireLe)}, une seule fois. Il ne sera plus montré : remettez-le à la personne, de vive
        voix ou en main propre, jamais avec son identifiant dans un même message.
      </p>
      <button type="button" className="secondary" onClick={onClose}>
        J’ai remis le code
      </button>
    </Notice>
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

function CompteRow(props: {
  compte: Compte
  own: boolean
  onSaved: () => void
  onIssued: (c: CompteEtCode) => void
}) {
  const { compte, own, onSaved, onIssued } = props
  const [mode, setMode] = useState<'lecture' | 'edition' | 'second-facteur' | 'mot-de-passe'>('lecture')
  const [roles, setRoles] = useState<Role[]>(compte.roles)
  const [actif, setActif] = useState(compte.actif)
  const [error, setError] = useState<unknown>(null)
  const [problem, setProblem] = useState<string | null>(null)
  const [sending, setSending] = useState(false)

  /** Une action critique à la fois ; l'erreur reste sur la ligne. */
  async function run(action: () => Promise<void>) {
    setError(null)
    setSending(true)
    try {
      await action()
      setMode('lecture')
    } catch (e) {
      setError(e)
    } finally {
      setSending(false)
    }
  }

  function edit() {
    setRoles(compte.roles)
    setActif(compte.actif)
    setProblem(null)
    setMode('edition')
  }

  function save() {
    const p = rolesProblem(roles)
    setProblem(p)
    if (p) return
    void run(async () => {
      await withRecentAuth(() =>
        apiJson<Compte>(apiPath`/admin/comptes/${compte.id}`, { host: 'iam', method: 'PATCH', json: { roles, actif } }),
      )
      onSaved()
    })
  }

  const newCode = () =>
    run(async () => {
      const path = apiPath`/admin/comptes/${compte.id}/activation`
      onIssued(await withRecentAuth(() => apiJson<CompteEtCode>(path, { host: 'iam', method: 'POST' })))
    })

  const resetSecondFactor = () =>
    run(async () => {
      const path = apiPath`/admin/comptes/${compte.id}/second-facteur`
      onIssued(await withRecentAuth(() => apiJson<CompteEtCode>(path, { host: 'iam', method: 'POST' })))
    })

  const forgetPassword = () =>
    run(async () => {
      const path = apiPath`/admin/comptes/${compte.id}/mot-de-passe`
      onIssued(await withRecentAuth(() => apiJson<CompteEtCode>(path, { host: 'iam', method: 'POST' })))
    })

  return (
    <tr>
      <td>{compte.identifiant}</td>
      <td>
        {mode === 'edition' ? (
          <RoleChoice value={roles} onChange={setRoles} legend={`Rôles de ${compte.identifiant}`} />
        ) : (
          compte.roles.map((r) => ROLE_LABELS[r]).join(', ')
        )}
        {problem && <Notice kind="erreur">{problem}</Notice>}
        {error !== null && <ErrorNotice error={error} />}
      </td>
      <td>{compte.etab}</td>
      <td>
        {mode === 'edition' ? (
          <label>
            <input type="checkbox" checked={actif} onChange={(e) => setActif(e.target.checked)} /> actif
          </label>
        ) : (
          <>
            {ETATS[compte.etat]}
            {compte.codeExpireLe && <p className="hint">code jusqu’au {formatDate(compte.codeExpireLe)}</p>}
          </>
        )}
      </td>
      <td>
        {own && 'votre compte'}
        {mode === 'edition' && (
          <>
            <button type="button" onClick={save} disabled={sending}>
              Enregistrer
            </button>{' '}
            <button type="button" className="secondary" onClick={() => setMode('lecture')}>
              Annuler
            </button>
          </>
        )}
        {mode === 'second-facteur' && (
          <>
            <p>
              Le second facteur et les codes de secours de {compte.identifiant} seront retirés, ses sessions fermées. Son mot de
              passe ne change pas.
            </p>
            <button type="button" onClick={resetSecondFactor} disabled={sending}>
              Confirmer la réinitialisation
            </button>{' '}
            <button type="button" className="secondary" onClick={() => setMode('lecture')}>
              Annuler
            </button>
          </>
        )}
        {mode === 'mot-de-passe' && (
          <>
            <p>
              Le mot de passe et le second facteur de {compte.identifiant} seront retirés, ses sessions fermées tout de suite. Le
              compte et son historique sont gardés. Vérifiez l’identité de la personne : le code suffit pour prendre le compte.
            </p>
            {compte.etat === 'a_activer' && (
              <p>Si ce compte n’a jamais été activé, utilisez plutôt « Nouveau code ».</p>
            )}
            <button type="button" onClick={forgetPassword} disabled={sending}>
              Confirmer et émettre un code
            </button>{' '}
            <button type="button" className="secondary" onClick={() => setMode('lecture')}>
              Annuler
            </button>
          </>
        )}
        {!own && mode === 'lecture' && (
          <>
            <button type="button" className="secondary" onClick={edit}>
              Modifier
            </button>{' '}
            {compte.etat === 'a_activer' && (
              <button type="button" className="secondary" onClick={newCode} disabled={sending}>
                Nouveau code
              </button>
            )}
            {compte.etat === 'actif' && (
              <button type="button" className="secondary" onClick={() => setMode('second-facteur')}>
                Réinitialiser le second facteur
              </button>
            )}{' '}
            {compte.etat !== 'desactive' && (
              <button type="button" className="secondary" onClick={() => setMode('mot-de-passe')}>
                Mot de passe oublié
              </button>
            )}
          </>
        )}
      </td>
    </tr>
  )
}

function NewAccount({ onIssued }: { onIssued: (c: CompteEtCode) => void }) {
  const id = useId()
  const [identifiant, setIdentifiant] = useState('')
  const [etab, setEtab] = useState('')
  const [roles, setRoles] = useState<Role[]>([])
  const [problem, setProblem] = useState<string | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [sending, setSending] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    const unite = etab.trim()
    const p = !LOGIN_RULE.test(identifiant)
      ? 'Identifiant : 3 à 64 caractères parmi a-z, 0-9, point, tiret, souligné ; le premier est une lettre ou un chiffre.'
      : unite && !UNITE.test(unite)
        ? 'Unité : 32 caractères au plus parmi les lettres sans accent, les chiffres, point, tiret, souligné et deux-points.'
        : rolesProblem(roles)
    setProblem(p)
    if (p) return
    setError(null)
    setSending(true)
    try {
      onIssued(
        await withRecentAuth(() =>
          apiJson<CompteEtCode>('/admin/comptes', {
            host: 'iam',
            method: 'POST',
            json: { identifiant, roles, ...(unite ? { etab: unite } : {}) },
          }),
        ),
      )
      setIdentifiant('')
      setEtab('')
      setRoles([])
    } catch (err) {
      setError(err)
    } finally {
      setSending(false)
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate aria-labelledby={`${id}-t`}>
      <h3 id={`${id}-t`}>Créer un compte</h3>
      <div className="field">
        <label htmlFor={`${id}-ident`}>Identifiant</label>
        <input
          id={`${id}-ident`}
          autoComplete="off"
          aria-describedby={`${id}-aide`}
          value={identifiant}
          onChange={(e) => setIdentifiant(e.target.value)}
        />
        <p id={`${id}-aide`} className="hint">
          Un pseudonyme, jamais le nom de la personne.
        </p>
      </div>
      <div className="field">
        <label htmlFor={`${id}-etab`}>Unité (facultatif)</label>
        <input
          id={`${id}-etab`}
          autoComplete="off"
          aria-describedby={`${id}-etab-aide`}
          value={etab}
          onChange={(e) => setEtab(e.target.value)}
        />
        <p id={`${id}-etab-aide`} className="hint">
          Laissé vide : votre unité.
        </p>
      </div>
      <RoleChoice value={roles} onChange={setRoles} legend="Rôles" />
      <p className="hint">
        Un code d’activation à usage unique sera montré une seule fois. La personne choisira elle-même son mot de passe et son second
        facteur.
      </p>
      {problem && <Notice kind="erreur">{problem}</Notice>}
      {error !== null && <ErrorNotice error={error} />}
      <button type="submit" disabled={sending}>
        Créer le compte
      </button>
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
      <label htmlFor={`${id}-v`}>{param.description}</label>
      {param.minimum !== undefined ? (
        <input
          id={`${id}-v`}
          type="number"
          required
          min={param.minimum}
          max={param.maximum}
          step={1}
          value={valeur}
          onChange={(e) => setValeur(e.target.value)}
        />
      ) : (
        <select id={`${id}-v`} value={valeur} onChange={(e) => setValeur(e.target.value)}>
          <option value="oui">Oui</option>
          <option value="non">Non</option>
        </select>
      )}
      <button type="submit" className="secondary">
        Enregistrer
      </button>
      {saved && <span className="tag tag-ok">enregistré</span>}
      {error !== null && <ErrorNotice error={error} />}
    </form>
  )
}
