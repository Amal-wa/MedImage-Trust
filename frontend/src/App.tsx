import { useEffect, useState, type ReactNode } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router'
import type { Role } from './api/types'
import { ReauthDialog } from './auth/ReauthDialog'
import { restoreSession } from './auth/session'
import { hasRole, useSession } from './auth/useSession'
import { APP_ROUTES } from './routes'
import { Activation } from './screens/Activation'
import { Callback } from './screens/Callback'
import { Home } from './screens/Home'
import { Login } from './screens/Login'
import { NotFound } from './screens/NotFound'
import { Layout } from './ui/Layout'
import { Notice } from './ui/Notice'

function RequireAuth() {
  const session = useSession()
  if (!session) return <Navigate to="/connexion" replace />
  return <Layout />
}

/** Rôle absent : même page que pour une route inconnue (SEC03). */
function RequireRole({ roles, children }: { roles: readonly Role[]; children: ReactNode }) {
  const session = useSession()
  return hasRole(session, roles) ? <>{children}</> : <NotFound />
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/connexion" element={<Login />} />
      <Route path="/connexion/retour" element={<Callback />} />
      <Route path="/activation" element={<Activation />} />
      <Route element={<RequireAuth />}>
        <Route index element={<Home />} />
        {APP_ROUTES.map((r) => (
          <Route key={r.path} path={r.path} element={<RequireRole roles={r.roles}>{r.element}</RequireRole>} />
        ))}
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  )
}

/** Au chargement : une tentative de reprise de session par le cookie de rafraîchissement (hors retour d'iam). */
export function App() {
  const location = useLocation()
  const [ready, setReady] = useState(location.pathname === '/connexion/retour')
  useEffect(() => {
    if (ready) return
    let live = true
    void restoreSession().finally(() => live && setReady(true))
    return () => {
      live = false
    }
  }, [ready])
  if (!ready) {
    return (
      <main id="contenu">
        <Notice kind="operation">Chargement…</Notice>
      </main>
    )
  }
  return (
    <>
      <AppRoutes />
      <ReauthDialog />
    </>
  )
}
