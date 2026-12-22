import { Link } from 'react-router'
import type { Image } from '../api/types'
import { hasRole, useSession } from '../auth/useSession'
import { ErrorNotice } from '../ui/ErrorNotice'
import { ETAT_IMAGE, MOTIF_NON_MARQUABLE, formatDate, imageCourte } from '../ui/libelles'
import { Notice } from '../ui/Notice'
import { useApi } from '../ui/useApi'

/** Images de l'établissement : état, statut « non marquable » affiché tel quel (RM05), accès à la validation. */
export function Images() {
  const { state } = useApi<Image[]>('/images')
  const session = useSession()
  const clinicien = hasRole(session, ['clinicien'])
  return (
    <section aria-labelledby="images">
      <h1 id="images">Images de l’établissement</h1>
      {state.status === 'loading' && <Notice kind="operation">Chargement…</Notice>}
      {state.status === 'error' && <ErrorNotice error={state.error} />}
      {state.status === 'ok' && state.data.length === 0 && <p>Aucune image.</p>}
      {state.status === 'ok' && state.data.length > 0 && (
        <table>
          <caption>Images archivées</caption>
          <thead>
            <tr>
              <th scope="col">Image</th>
              <th scope="col">Modalité</th>
              <th scope="col">Dimensions</th>
              <th scope="col">Importée le</th>
              <th scope="col">État</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            {state.data.map((img) => (
              <tr key={img.id}>
                <td data-testid="image-id">{imageCourte(img)}</td>
                <td>{img.modalite}</td>
                <td>
                  {img.colonnes} × {img.lignes}
                </td>
                <td>{formatDate(img.importeeLe)}</td>
                <td>
                  {ETAT_IMAGE[img.etat]}
                  {img.motifNonMarquable && ` — ${MOTIF_NON_MARQUABLE[img.motifNonMarquable]}`}
                </td>
                <td>
                  <Link to={`/images/${encodeURIComponent(img.id)}/roni`}>RONI</Link>
                  {clinicien && (img.etat === 'marquable' || img.etat === 'non_marquable') && (
                    <>
                      {' · '}
                      <Link to={`/emission?image=${encodeURIComponent(img.id)}`}>Émettre</Link>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
