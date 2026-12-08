import { sha3_224 } from '@noble/hashes/sha3.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'

/**
 * Hachage du mot de passe dans le navigateur avant envoi (SEC02) : hex(SHA3-224(UTF-8(NFKC(mot de passe)))),
 * en minuscules (56 caractères), par @noble/hashes (bibliothèque auditée). Le serveur applique ensuite Argon2id.
 * Le mot de passe saisi n'est jamais journalisé, stocké ni placé dans une URL : il ne vit que dans l'état du
 * formulaire, vidé après l'envoi.
 */
export const PASSWORD_MIN = 12
export const PASSWORD_MAX = 128

export function hashPassword(password: string): string {
  return bytesToHex(sha3_224(utf8ToBytes(password.normalize('NFKC'))))
}

/** Longueur en points de code après NFKC, comme PasswordPolicy d'iam ; null si acceptable. */
export function passwordLengthProblem(password: string): string | null {
  const n = [...password.normalize('NFKC')].length
  if (n < PASSWORD_MIN) return `Le mot de passe compte au moins ${PASSWORD_MIN} caractères.`
  if (n > PASSWORD_MAX) return `Le mot de passe compte au plus ${PASSWORD_MAX} caractères.`
  return null
}
