import { setUnauthenticatedHandler } from '../api/client'
import { logout, setSessionExpiredHandler } from './session'

/**
 * 401 de l'API : déconnexion complète (révocation côté iam, dont la famille du cookie de rafraîchissement, puis purge
 * de la mémoire et des caches). Un rechargement ne rétablit donc pas une session que l'API a refusée. La disparition
 * de la session renvoie à /connexion (RequireAuth). Aucun nouvel essai de rafraîchissement : pas de boucle (SEC02).
 * Rafraîchissement refusé : la purge est faite par session.ts.
 */
export function wireSession(): void {
  setUnauthenticatedHandler(() => {
    void logout('expired')
  })
  setSessionExpiredHandler(() => {})
}
