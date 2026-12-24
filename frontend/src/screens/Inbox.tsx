import { Link } from 'react-router'
import type { CopieRecue, PageCopies } from '../api/types'
import { formatDate } from '../ui/libelles'
import { MorePages } from '../ui/MorePages'
import { usePages } from '../ui/usePages'

const copiesOf = (page: PageCopies): CopieRecue[] => page.copies

/** CU15 : copies adressées à l'utilisateur. */
export function Inbox() {
  const pages = usePages('/reception', copiesOf)
  return (
    <section aria-labelledby="reception">
      <h1 id="reception">Boîte de réception</h1>
      {!pages.loading && pages.error === null && pages.rows.length === 0 && <p>Aucune copie reçue.</p>}
      {pages.rows.length > 0 && (
        <table>
          <caption>Copies reçues</caption>
          <thead>
            <tr>
              <th scope="col">Reçue le</th>
              <th scope="col">Émetteur</th>
              <th scope="col">Flux</th>
              <th scope="col">Modalité</th>
              <th scope="col">Marquage</th>
              <th scope="col">Consulter</th>
            </tr>
          </thead>
          <tbody>
            {pages.rows.map((c) => (
              <tr key={c.id}>
                <td>{formatDate(c.recueLe)}</td>
                <td data-testid="emetteur">{c.emetteur}</td>
                <td>{c.flux === 'clinique' ? 'Clinique' : 'Recherche'}</td>
                <td>{c.modalite}</td>
                <td>
                  {c.degradee ? (
                    <span className="tag tag-warning">copie non marquée (mode dégradé)</span>
                  ) : (
                    'Copie marquée'
                  )}
                </td>
                <td>
                  <Link to={`/reception/${encodeURIComponent(c.id)}`}>Consulter</Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <MorePages pages={pages} label="Afficher plus de copies" />
    </section>
  )
}
