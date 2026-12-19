/**
 * Mot de passe saisi (SEC02) : envoyé tel quel à iam, dans le corps d'un POST, sous TLS (HSTS). iam applique
 * Argon2id sur UTF-8(NFKC(mot de passe)) et sa propre politique. Le mot de passe n'est jamais journalisé, stocké ni
 * placé dans une URL : il ne vit que dans l'état du formulaire, vidé à l'envoi.
 */
export const PASSWORD_MIN = 12
export const PASSWORD_MAX = 128

/** Longueur en points de code après NFKC, comme PasswordPolicy d'iam ; null si acceptable. Confort seulement. */
export function passwordLengthProblem(password: string): string | null {
  const n = [...password.normalize('NFKC')].length
  if (n < PASSWORD_MIN) return `Le mot de passe compte au moins ${PASSWORD_MIN} caractères.`
  if (n > PASSWORD_MAX) return `Le mot de passe compte au plus ${PASSWORD_MAX} caractères.`
  return null
}
