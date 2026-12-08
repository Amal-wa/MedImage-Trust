import { setUnauthenticatedHandler } from '../api/client'
import { purgeLocal, setSessionExpiredHandler } from './session'

/**
 * 401 de l'API ou rafraîchissement refusé : purge de la mémoire et des caches ; la disparition de la session
 * renvoie à /connexion (RequireAuth). Aucun nouvel essai de rafraîchissement : pas de boucle (SEC02).
 */
export function wireSession(): void {
  setUnauthenticatedHandler(() => {
    void purgeLocal()
  })
  setSessionExpiredHandler(() => {})
}
