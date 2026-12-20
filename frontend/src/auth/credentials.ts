/**
 * Contrat de saisie avec iam (middleware/iam, POST /oauth/authorize et /reauth) : iam est la référence.
 *  - identifiant : contrainte SQL account.login et LoginService, ^[a-z0-9][a-z0-9._-]{2,63}$ : la saisie est ramenée
 *    en minuscules, sans espace de tête ni de fin (aucun compte ne peut porter de majuscule) ;
 *  - mot de passe : envoyé tel que saisi, en POST, sous TLS ; aucune règle côté navigateur à la connexion (seulement
 *    « champ requis ») : les règles de mot de passe s'appliquent à la création et au changement, côté serveur ;
 *  - TOTP : 6 chiffres (Totp.CODE) ;
 *  - code de secours : forme canonique de RecoveryCodes.canonical : majuscules, sans espace ni tiret, 10 caractères
 *    de l'alphabet sans I, L, O, 0 ni 1.
 * Le mot de passe et les codes ne sont jamais journalisés, stockés ni placés dans une URL.
 */
export const LOGIN_RULE = /^[a-z0-9][a-z0-9._-]{2,63}$/
export const TOTP_RULE = /^[0-9]{6}$/
const RECOVERY_RULE = /^[A-HJKMNP-Z2-9]{10}$/

/** Identifiant tel qu'iam le cherche : sans espace de tête ni de fin, en minuscules. */
export function normalizeLogin(input: string): string {
  return input.trim().toLowerCase()
}

/** Forme canonique d'un code de secours (comme iam), ou null s'il ne peut pas en être un. */
export function canonicalRecoveryCode(input: string): string | null {
  if (input.length > 32) return null
  const s = input.replace(/[ -]/g, '').toUpperCase()
  return RECOVERY_RULE.test(s) ? s : null
}
