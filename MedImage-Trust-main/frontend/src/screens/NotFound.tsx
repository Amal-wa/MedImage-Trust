/**
 * Page « introuvable », identique pour une route inconnue et pour une route non autorisée au rôle (SEC03 : une
 * ressource interdite et une ressource inexistante se traitent de la même façon).
 */
export function NotFound() {
  return (
    <section aria-labelledby="introuvable" data-testid="introuvable">
      <h1 id="introuvable">Page introuvable</h1>
      <p>La page demandée n’existe pas ou n’est pas disponible.</p>
    </section>
  )
}
