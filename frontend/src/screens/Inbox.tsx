import { Link } from 'react-router'
import type { CopieRecue } from '../api/types'
import { ErrorNotice } from '../ui/ErrorNotice'
import { formatDate } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'

/** CU15 : copies adressées à l'utilisateur. */
export function Inbox() {
  const { state } = useApi<CopieRecue[]>('/reception')
  return (
    <section aria-labelledby="reception">
      <h1 id="reception">Boîte de réception</h1>
      {state.status === 'loading' && <Notice kind="operation">Chargement…</Notice>}
      {state.status === 'error' && <ErrorNotice error={state.error} />}
      {state.status === 'ok' && state.data.length === 0 && <p>Aucune copie reçue.</p>}
      {state.status === 'ok' && state.data.length > 0 && (
        <table>
          <caption>Copies reçues</caption>
          <thead>
            <tr>
              <th scope="col">Reçue le</th>
              <th scope="col">Émetteur</th>
              <th scope="col">Flux</th>
              <th scope="col">Modalité</th>
              <th scope="col">Description</th>
              <th scope="col">Consulter</th>
            </tr>
          </thead>
          <tbody>
            {state.data.map((c) => (
              <tr key={c.id}>
                <td>{formatDate(c.recueLe)}</td>
                <td data-testid="emetteur">{c.emetteur}</td>
                <td>{c.flux === 'clinique' ? 'Clinique' : 'Recherche'}</td>
                <td>{c.modalite}</td>
                <td>
                  <span data-testid="libelle">{c.libelle ?? '—'}</span>
                  {c.degradee && <span className="tag tag-warning"> copie non marquée (mode dégradé)</span>}
                </td>
                <td>
                  <Link to={`/reception/${encodeURIComponent(c.id)}`}>Consulter</Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
