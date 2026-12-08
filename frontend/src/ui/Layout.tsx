import { useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router'
import { logout } from '../auth/session'
import { hasRole, useSession } from '../auth/useSession'
import { APP_ROUTES } from '../routes'
import { ROLE_LABELS } from './libelles'

export function Layout() {
  const session = useSession()
  const navigate = useNavigate()
  const [leaving, setLeaving] = useState(false)
  const links = APP_ROUTES.filter((r) => r.nav && hasRole(session, r.roles))

  async function onLogout() {
    setLeaving(true)
    await logout()
    navigate('/connexion', { replace: true })
  }

  return (
    <>
      <a className="skip" href="#contenu">
        Aller au contenu
      </a>
      <header className="app-header">
        <p className="app-name">MedImage-Trust</p>
        <p className="who" data-testid="who">
          {session?.claims.roles.map((r) => ROLE_LABELS[r]).join(', ')}
          {session?.claims.etab ? ` — ${session.claims.etab}` : ''}
        </p>
        <button type="button" className="secondary" onClick={onLogout} disabled={leaving}>
          Se déconnecter
        </button>
      </header>
      <nav aria-label="Navigation principale" className="app-nav">
        <ul>
          <li>
            <NavLink to="/" end>
              Accueil
            </NavLink>
          </li>
          {links.map((r) => (
            <li key={r.path}>
              <NavLink to={r.path}>{r.label}</NavLink>
            </li>
          ))}
        </ul>
      </nav>
      <main id="contenu" tabIndex={-1}>
        <Outlet />
      </main>
    </>
  )
}
