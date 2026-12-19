import { useEffect, useId, useState, type FormEvent } from 'react'
import { Navigate, useLocation } from 'react-router'
import { loadEtablissements, type Etablissement } from '../config/etablissements'
import { passwordLengthProblem } from '../auth/password'
import { clearTransit } from '../auth/pkceTransit'
import { startLogin, takeEndReason } from '../auth/session'
import { useSession } from '../auth/useSession'
import { Notice } from '../ui/Notice'
import { RetryAfter } from '../ui/RetryAfter'

/**
 * CU01 : établissement, identifiant, mot de passe (envoyé tel que saisi, en POST, sous TLS : SEC02) et TOTP ou code
 * de secours. Au montage, tout transit PKCE resté d'une connexion abandonnée est effacé (F-L1).
 */
interface LoginState {
  erreur?: 'refused' | 'state' | 'busy' | 'unavailable'
  retryAfter?: number
}

const ERREURS: Record<NonNullable<LoginState['erreur']>, string> = {
  refused: 'Identification refusée. Vérifiez vos informations et réessayez.',
  state: 'La connexion n’a pas pu être vérifiée. Recommencez.',
  busy: 'Trop de tentatives ou service saturé. Patientez avant de réessayer.',
  unavailable: 'Le service d’identification est indisponible. Réessayez plus tard.',
}

export function Login() {
  const session = useSession()
  const location = useLocation()
  const navState = (location.state ?? {}) as LoginState
  const [endReason] = useState(() => takeEndReason())
  const [etablissements, setEtablissements] = useState<readonly Etablissement[] | 'erreur' | null>(null)
  const [tenant, setTenant] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [mode, setMode] = useState<'totp' | 'secours'>('totp')
  const [totp, setTotp] = useState('')
  const [recovery, setRecovery] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const [sending, setSending] = useState(false)
  const id = useId()

  useEffect(() => {
    clearTransit()
    let live = true
    loadEtablissements().then(
      (list) => {
        if (!live) return
        setEtablissements(list)
        setTenant((t) => t || (list[0]?.id ?? ''))
      },
      () => live && setEtablissements('erreur'),
    )
    return () => {
      live = false
    }
  }, [])

  if (session) return <Navigate to="/" replace />
  const ready = Array.isArray(etablissements)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    const lengthProblem = passwordLengthProblem(password)
    if (!tenant) return setProblem('Choisissez votre établissement.')
    if (!username.trim()) return setProblem('Saisissez votre identifiant.')
    if (lengthProblem) return setProblem(lengthProblem)
    if (mode === 'totp' && !/^\d{6}$/.test(totp)) return setProblem('Le code TOTP compte 6 chiffres.')
    if (mode === 'secours' && !/^[A-Za-z0-9-]{6,32}$/.test(recovery)) return setProblem('Code de secours invalide.')
    setProblem(null)
    setSending(true)
    const pw = password
    setPassword('') // le mot de passe ne reste pas dans l'état du formulaire
    try {
      await startLogin(
        mode === 'totp'
          ? { tenant, username: username.trim(), password: pw, totp }
          : { tenant, username: username.trim(), password: pw, recoveryCode: recovery },
      )
    } catch {
      setSending(false)
      setProblem('La connexion n’a pas pu démarrer. Réessayez.')
    }
  }

  return (
    <main id="contenu" className="login">
      <h1>MedImage-Trust — Connexion</h1>
      {endReason === 'expired' && <Notice kind="avertissement">Votre session a expiré. Reconnectez-vous.</Notice>}
      {endReason === 'logout' && <Notice kind="resultat">Vous êtes déconnecté.</Notice>}
      {navState.erreur && (
        <Notice kind="erreur">
          <p>{ERREURS[navState.erreur]}</p>
          {navState.retryAfter !== undefined && <RetryAfter seconds={navState.retryAfter} />}
        </Notice>
      )}
      {problem && <Notice kind="erreur">{problem}</Notice>}
      {etablissements === 'erreur' && (
        <Notice kind="erreur">La liste des établissements est indisponible. Réessayez plus tard.</Notice>
      )}
      <form onSubmit={onSubmit} noValidate>
        <div className="field">
          <label htmlFor={`${id}-etab`}>Établissement</label>
          <select id={`${id}-etab`} value={tenant} onChange={(e) => setTenant(e.target.value)} disabled={!ready}>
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
          <input
            id={`${id}-user`}
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
        </div>
        <div className="field">
          <label htmlFor={`${id}-pw`}>Mot de passe</label>
          <input
            id={`${id}-pw`}
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
        </div>
        <fieldset className="field">
          <legend>Second facteur</legend>
          <label>
            <input type="radio" name="second" checked={mode === 'totp'} onChange={() => setMode('totp')} /> Code TOTP
          </label>
          <label>
            <input type="radio" name="second" checked={mode === 'secours'} onChange={() => setMode('secours')} />{' '}
            Code de secours
          </label>
        </fieldset>
        {mode === 'totp' ? (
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
        ) : (
          <div className="field">
            <label htmlFor={`${id}-sec`}>Code de secours</label>
            <input id={`${id}-sec`} autoComplete="off" value={recovery} onChange={(e) => setRecovery(e.target.value)} />
          </div>
        )}
        <button type="submit" disabled={sending || !ready}>
          {sending ? 'Connexion…' : 'Se connecter'}
        </button>
      </form>
    </main>
  )
}
