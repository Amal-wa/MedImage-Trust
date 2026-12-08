import { bytesToBase64Url } from '../auth/claims'
import { apiFetch } from './client'

/**
 * Envoi d'un fichier DICOM (SEC-F02, SEC-F03, SEC08, §6.2 de la Partie A).
 *  - Taille contrôlée AVANT toute lecture : un fichier > 80 Mio n'est jamais lu (File.size seulement).
 *  - SHA-256 calculé par crypto.subtle, envoyé dans Repr-Digest (RFC 9530), puis comparé à celui que renvoie le
 *    serveur ; les deux valeurs sont affichées pour confirmation.
 *  - Délai d'envoi : 120 s.
 */
export const MAX_FILE_BYTES = 83_886_080 // 80 Mio
export const UPLOAD_TIMEOUT_MS = 120_000

export class FileTooLargeError extends Error {
  readonly size: number
  constructor(size: number) {
    super('Fichier refusé : la taille dépasse 80 Mio (83 886 080 octets).')
    this.name = 'FileTooLargeError'
    this.size = size
  }
}

export class EmptyFileError extends Error {
  constructor() {
    super('Fichier refusé : il est vide.')
    this.name = 'EmptyFileError'
  }
}

/** Contrôle de taille sans lecture du contenu (SEC-F02, SEC08). */
export function checkFileSize(file: Blob): void {
  if (file.size > MAX_FILE_BYTES) throw new FileTooLargeError(file.size)
  if (file.size === 0) throw new EmptyFileError()
}

export interface Digest {
  hex: string
  base64: string
}

export async function sha256(file: Blob): Promise<Digest> {
  checkFileSize(file)
  const buf = await file.arrayBuffer()
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', buf))
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  const b64url = bytesToBase64Url(bytes)
  const base64 = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='
  return { hex, base64 }
}

export interface UploadResult<T> {
  body: T
  clientSha256: string
  serverSha256: string | undefined
  /** Vrai seulement si le serveur a renvoyé exactement le SHA-256 calculé par la PWA. */
  confirmed: boolean
  location: string | null
}

/** POST d'un fichier DICOM ; T doit porter `sha256` (hex) renvoyé par le serveur pour confirmation. */
export async function uploadDicom<T extends { sha256?: string }>(path: string, file: File): Promise<UploadResult<T>> {
  checkFileSize(file)
  const digest = await sha256(file)
  const res = await apiFetch(path, {
    method: 'POST',
    body: file,
    headers: { 'Content-Type': 'application/dicom', 'Repr-Digest': `sha-256=:${digest.base64}:` },
    timeoutMs: UPLOAD_TIMEOUT_MS,
  })
  const body = (await res.json()) as T
  const server = typeof body.sha256 === 'string' ? body.sha256.toLowerCase() : undefined
  return {
    body,
    clientSha256: digest.hex,
    serverSha256: server,
    confirmed: server === digest.hex,
    location: res.headers.get('Location'),
  }
}
