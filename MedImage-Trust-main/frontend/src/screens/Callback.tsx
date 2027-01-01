import { useEffect } from 'react'
import { useNavigate } from 'react-router'
import { completeLogin, type CallbackResult } from '../auth/session'
import { Notice } from '../ui/Notice'

/**
 * /connexion/retour : échange du code contre le jeton (PKCE). Le code est retiré de l'URL (navigation avec
 * remplacement de l'historique). Un seul échange par URL, même si l'effet est rejoué (StrictMode).
 */
let inFlight: { search: string; result: Promise<CallbackResult> } | null = null

export function exchangeOnce(search: string): Promise<CallbackResult> {
  if (inFlight?.search !== search) inFlight = { search, result: completeLogin(search) }
  return inFlight.result
}

export function Callback() {
  const navigate = useNavigate()
  useEffect(() => {
    const search = window.location.search
    void exchangeOnce(search).then((r) => {
      if (r.ok) navigate('/', { replace: true })
      else navigate('/connexion', { replace: true, state: { erreur: r.reason, retryAfter: r.retryAfter } })
    })
  }, [navigate])
  return (
    <main id="contenu">
      <Notice kind="operation">Connexion en cours…</Notice>
    </main>
  )
}
