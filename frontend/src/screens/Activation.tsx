import { QRCodeSVG } from 'qrcode.react'
import { useEffect, useId, useState, type FormEvent } from 'react'
import { flushSync } from 'react-dom'
import { Link, Navigate } from 'react-router'
import {
  canonicalActivationCode, commencerActivation, terminerActivation, type Claim, type MotifMotDePasse, type Refus,
} from '../auth/activation'
import { LOGIN_RULE, normalizeLogin, TOTP_RULE } from '../auth/credentials'
import { useSession } from '../auth/useSession'
import { Notice } from '../ui/Notice'
import { RetryAfter } from '../ui/RetryAfter'
import { useEtablissements } from '../ui/useEtablissements'

const MOTIFS: Record<MotifMotDePasse, string> = {
  too_short: 'Mot de passe trop court : 12 caractères au moins.',
  too_long: 'Mot de passe trop long : 128 caractères au plus.',
  common: 'Ce mot de passe est trop courant. Choisissez-en un autre.',
  context_word: 'Ce mot de passe contient un mot lié à l’application ou à l’établissement. Choisissez-en un autre.',
}

function message(r: Refus): string {
  switch (r.reason) {
    case 'refused':
      return 'Activation refusée. Vérifiez vos informations. Si le code a plus de 24 heures, demandez-en un nouveau à votre administrateur.'
    case 'password':
      return r.motif ? MOTIFS[r.motif] : 'Ce mot de passe est refusé. Choisissez-en un autre.'
    case 'totp':
      return 'Code TOTP refusé. Attendez le code suivant de votre application, puis réessayez.'
    case 'busy':
      return 'Trop de tentatives. Patientez avant de réessayer.'
    case 'unavailable':
      return 'Le service d’identification est indisponible. Réessayez plus tard.'
  }
}

function RefusNotice({ refus }: { refus: Refus }) {
  return (
    <Notice kind="erreur">
      <p>{message(refus)}</p>
      {refus.reason === 'busy' && refus.retryAfter !== undefined && <RetryAfter seconds={refus.retryAfter} />}
    </Notice>
  )
}

interface Enrolement {
  claim: Claim
  secret: string
  otpauthUri: string
  nouveau: boolean
}

/**
 * CU09 : activation d'un compte par son titulaire, avec le code à usage unique remis par l'administrateur. Compte neuf : le
 * titulaire choisit son mot de passe ; mot de passe oublié : de même ; second facteur réinitialisé : il saisit son mot de passe
 * actuel. Rien n'est stocké : quitter la page efface la saisie, le secret, son QR code et les codes de secours.
 */
export function Activation() {
  const session = useSession()
  const [enrolement, setEnrolement] = useState<Enrolement | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)
  const [visite, setVisite] = useState(0)

  // Page quittée : vidée avant que le navigateur ne la garde pour le bouton « Précédent ». `visite` recrée les formulaires vides.
  useEffect(() => {
    const vider = () =>
      flushSync(() => {
        setEnrolement(null)
        setCodes(null)
        setVisite((n) => n + 1)
      })
    window.addEventListener('pagehide', vider)
    return () => window.removeEventListener('pagehide', vider)
  }, [])

  if (session) return <Navigate to="/" replace />
  return (
    <main id="contenu" className="login">
      <h1>Activer mon compte</h1>
      {codes ? (
        <CodesSecours codes={codes} />
      ) : enrolement ? (
        <Fin
          enrolement={enrolement}
          onDone={(c) => {
            setEnrolement(null)
            setCodes(c)
          }}
          onRestart={() => setEnrolement(null)}
        />
      ) : (
        <Debut key={visite} onStarted={setEnrolement} />
      )}
      {!codes && (
        <p>
          <Link to="/connexion">Retour à la connexion</Link>
        </p>
      )}
    </main>
  )
}

function Debut({ onStarted }: { onStarted: (e: Enrolement) => void }) {
  const id = useId()
  const etablissements = useEtablissements()
  const [choix, setChoix] = useState('')
  const [identifiant, setIdentifiant] = useState('')
  const [code, setCode] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const [refus, setRefus] = useState<Refus | null>(null)
  const [sending, setSending] = useState(false)
  const ready = Array.isArray(etablissements)
  const tenant = choix || (ready ? (etablissements[0]?.id ?? '') : '')

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setRefus(null)
    const login = normalizeLogin(identifiant)
    const canonical = canonicalActivationCode(code)
    if (!tenant) return setProblem('Choisissez votre établissement.')
    if (!LOGIN_RULE.test(login)) {
      return setProblem('L’identifiant compte 3 à 64 caractères : lettres, chiffres, point, souligné ou tiret.')
    }
    if (!canonical) {
      return setProblem('Le code d’activation compte 16 caractères (lettres et chiffres, tirets et espaces ignorés).')
    }
    setProblem(null)
    setSending(true)
    const claim = { tenant, identifiant: login, code: canonical }
    const r = await commencerActivation(claim)
    setSending(false)
    if (r.ok) onStarted({ claim, secret: r.secret, otpauthUri: r.otpauthUri, nouveau: r.nouveau })
    else setRefus(r)
  }

  return (
    <form onSubmit={onSubmit} noValidate>
      <p className="hint">Votre administrateur vous a remis un code d’activation. Il sert une seule fois, pendant 24 heures.</p>
      {problem && <Notice kind="erreur">{problem}</Notice>}
      {refus && <RefusNotice refus={refus} />}
      {etablissements === 'erreur' && (
        <Notice kind="erreur">La liste des établissements est indisponible. Réessayez plus tard.</Notice>
      )}
      <div className="field">
        <label htmlFor={`${id}-etab`}>Établissement</label>
        <select id={`${id}-etab`} value={tenant} onChange={(e) => setChoix(e.target.value)} disabled={!ready}>
          {ready &&
            etablissements.map((t) => (
              <option key={t.id} value={t.id}>
                {t.libelle}
              </option>
            ))}
        </select>
      </div>
      <div className="field">
        <label htmlFor={`${id}-user`}>Identifiant</label>
        <input id={`${id}-user`} autoComplete="username" value={identifiant} onChange={(e) => setIdentifiant(e.target.value)} />
      </div>
      <div className="field">
        <label htmlFor={`${id}-code`}>Code d’activation</label>
        <input id={`${id}-code`} autoComplete="off" spellCheck={false} value={code} onChange={(e) => setCode(e.target.value)} />
      </div>
      <button type="submit" disabled={sending || !ready}>
        {sending ? 'Vérification…' : 'Continuer'}
      </button>
    </form>
  )
}

function Fin(props: { enrolement: Enrolement; onDone: (codes: string[]) => void; onRestart: () => void }) {
  const { claim, secret, otpauthUri, nouveau } = props.enrolement
  const id = useId()
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [totp, setTotp] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const [refus, setRefus] = useState<Refus | null>(null)
  const [sending, setSending] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setRefus(null)
    if (!password) return setProblem('Saisissez votre mot de passe.')
    if (nouveau && password !== confirmation) return setProblem('Les deux mots de passe sont différents.')
    if (!TOTP_RULE.test(totp)) return setProblem('Le code TOTP compte 6 chiffres.')
    setProblem(null)
    setSending(true)
    const r = await terminerActivation(claim, password, totp)
    setSending(false)
    setTotp('')
    if (r.ok) return props.onDone(r.codesSecours)
    if (r.reason === 'password' || r.reason === 'refused') {
      setPassword('')
      setConfirmation('')
    }
    setRefus(r)
  }

  return (
    <form onSubmit={onSubmit} noValidate>
      {problem && <Notice kind="erreur">{problem}</Notice>}
      {refus && <RefusNotice refus={refus} />}
      <h2>1. Application d’authentification</h2>
      <p>
        Dans votre application, ajoutez un compte en scannant ce QR code. Il n’est montré qu’ici : ne le photographiez pas, ne
        l’envoyez à personne.
      </p>
      {/* Dessiné dans la page (SVG) : la clé n'est envoyée à aucun service. */}
      <QRCodeSVG
        value={otpauthUri}
        size={200}
        level="M"
        marginSize={4}
        title="QR code à scanner avec l’application d’authentification"
        data-testid="qr-totp"
      />
      <p>Sans appareil photo, saisissez cette clé (type TOTP, 6 chiffres, 30 secondes) :</p>
      <p>
        <code data-testid="secret-totp">{secret.match(/.{1,4}/g)?.join(' ')}</code>
      </p>
      <p>
        <a href={otpauthUri}>Ouvrir dans l’application de cet appareil</a>
      </p>
      <div className="field">
        <label htmlFor={`${id}-totp`}>Code TOTP (6 chiffres)</label>
        <input
          id={`${id}-totp`}
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          value={totp}
          onChange={(e) => setTotp(e.target.value.replace(/\D/g, ''))}
        />
      </div>
      <h2>2. Mot de passe</h2>
      <div className="field">
        <label htmlFor={`${id}-pw`}>{nouveau ? 'Nouveau mot de passe' : 'Mot de passe actuel'}</label>
        <input
          id={`${id}-pw`}
          type="password"
          autoComplete={nouveau ? 'new-password' : 'current-password'}
          aria-describedby={`${id}-regle`}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <p id={`${id}-regle`} className="hint">
          {nouveau
            ? '12 à 128 caractères. Une phrase longue convient. Personne d’autre ne le connaît.'
            : 'Votre mot de passe ne change pas : seul le second facteur est remplacé.'}
        </p>
      </div>
      {nouveau && (
        <div className="field">
          <label htmlFor={`${id}-pw2`}>Confirmer le mot de passe</label>
          <input
            id={`${id}-pw2`}
            type="password"
            autoComplete="new-password"
            value={confirmation}
            onChange={(e) => setConfirmation(e.target.value)}
          />
        </div>
      )}
      <button type="submit" disabled={sending}>
        {sending ? 'Activation…' : 'Activer le compte'}
      </button>{' '}
      <button type="button" className="secondary" onClick={props.onRestart}>
        Recommencer
      </button>
    </form>
  )
}

function CodesSecours({ codes }: { codes: string[] }) {
  return (
    <>
      <Notice kind="resultat">Votre compte est activé.</Notice>
      <h2>Codes de secours</h2>
      <p>
        Notez ces codes et gardez-les en lieu sûr. Chacun sert une fois, si vous perdez votre application d’authentification.
        Ils ne seront plus montrés.
      </p>
      <ul data-testid="codes-secours">
        {codes.map((c) => (
          <li key={c}>
            <code>{c}</code>
          </li>
        ))}
      </ul>
      <p>
        <Link to="/connexion">J’ai noté mes codes, me connecter</Link>
      </p>
    </>
  )
}
