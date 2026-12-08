import { Link } from 'react-router'
import { hasRole, useSession } from '../auth/useSession'
import { APP_ROUTES } from '../routes'

export function Home() {
  const session = useSession()
  const links = APP_ROUTES.filter((r) => r.nav && hasRole(session, r.roles))
  return (
    <section aria-labelledby="accueil">
      <h1 id="accueil">Accueil</h1>
      {links.length === 0 ? (
        <p>Aucune fonction n’est disponible pour votre rôle.</p>
      ) : (
        <ul className="cards">
          {links.map((r) => (
            <li key={r.path}>
              <Link to={r.path}>{r.label}</Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
