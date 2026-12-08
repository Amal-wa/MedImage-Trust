/**
 * Registre des URL blob: des aperçus (SEC04 : aucune image hors mémoire). Chaque URL est révoquée au démontage du
 * composant et toutes le sont à la déconnexion.
 */
const urls = new Set<string>()

export function createObjectUrl(blob: Blob): string {
  const u = URL.createObjectURL(blob)
  urls.add(u)
  return u
}

export function revokeObjectUrl(u: string): void {
  if (urls.delete(u)) URL.revokeObjectURL(u)
}

export function revokeAllObjectUrls(): void {
  for (const u of urls) URL.revokeObjectURL(u)
  urls.clear()
}

export function liveObjectUrlCount(): number {
  return urls.size
}
