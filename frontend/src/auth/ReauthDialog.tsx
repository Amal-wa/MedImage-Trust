import { useEffect, useId, useRef, useState, useSyncExternalStore, type FormEvent } from 'react'
import { ApiError } from '../api/errors'
import { ErrorNotice } from '../ui/ErrorNotice'
import { Notice } from '../ui/Notice'
import { passwordLengthProblem } from './password'
import { cancelReauth, isReauthOpen, resolveReauth, subscribeReauth } from './reauth'
import { reauthenticate } from './session'

/** Fenêtre modale de ré-authentification (SEC02) : mot de passe (haché) et TOTP ou code de secours. */
export function ReauthDialog() {
  const open = useSyncExternalStore(subscribeReauth, isReauthOpen, isReauthOpen)
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) {
      if (typeof d.showModal === 'function') d.showModal()
      else d.setAttribute('open', '')
    }
    if (!open && d.open) {
      if (typeof d.close === 'function') d.close()
      else d.removeAttribute('open')
    }
  }, [open])
  return (
    <dialog ref={ref} className="reauth" aria-labelledby="reauth-titre" onCancel={() => cancelReauth()}>
      {open && <ReauthForm />}
    </dialog>
  )
}

function ReauthForm() {
  const id = useId()
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    const p = passwordLengthProblem(password)
    if (p) return setError(new Error(p))
    if (!/^\d{6}$/.test(totp)) return setError(new Error('Le code TOTP compte 6 chiffres.'))
    setBusy(true)
    setError(null)
    const pw = password
    setPassword('')
    try {
      await reauthenticate(pw, { totp })
      resolveReauth()
    } catch (err) {
      setBusy(false)
      setError(err instanceof ApiError && err.kind === 'unauthenticated' ? new ApiError('invalid') : err)
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate>
      <h2 id="reauth-titre">Confirmez votre identité</h2>
      <p>Cette action est critique : votre dernière authentification date de plus de 5 minutes.</p>
      {error instanceof ApiError ? (
        <ErrorNotice error={error} />
      ) : error instanceof Error ? (
        <Notice kind="erreur">{error.message}</Notice>
      ) : null}
      <div className="field">
        <label htmlFor={`${id}-pw`}>Mot de passe</label>
        <input
          id={`${id}-pw`}
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor={`${id}-totp`}>Code TOTP</label>
        <input
          id={`${id}-totp`}
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          value={totp}
          onChange={(e) => setTotp(e.target.value.replace(/\D/g, ''))}
        />
      </div>
      <div className="actions">
        <button type="submit" disabled={busy}>
          Confirmer
        </button>
        <button type="button" className="secondary" onClick={() => cancelReauth()}>
          Annuler
        </button>
      </div>
    </form>
  )
}
