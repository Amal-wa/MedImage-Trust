/**
 * Trusted Types (CSP require-trusted-types-for 'script') : seules ces politiques produisent une URL de script. Chaque
 * politique n'accepte qu'une liste fermée de chemins de la même origine ; toute autre valeur est refusée.
 * Navigateur sans Trusted Types : la chaîne est rendue telle quelle, après le même contrôle.
 */
interface TrustedTypePolicyLike {
  createScriptURL(input: string): unknown
}

interface TrustedTypesFactoryLike {
  createPolicy(name: string, rules: { createScriptURL: (input: string) => string }): TrustedTypePolicyLike
}

function factory(): TrustedTypesFactoryLike | undefined {
  return (globalThis as { trustedTypes?: TrustedTypesFactoryLike }).trustedTypes
}

/** Politique nommée qui n'autorise que les chemins donnés (même origine). */
export function scriptUrlPolicy(name: string, allowed: readonly string[]): (path: string) => string {
  const check = (input: string): string => {
    const u = new URL(input, window.location.href)
    if (u.origin !== window.location.origin || !allowed.includes(u.pathname) || u.search || u.hash) {
      throw new TypeError(`URL de script refusée : ${u.pathname}`)
    }
    return u.pathname
  }
  const policy = factory()?.createPolicy(name, { createScriptURL: check })
  // L'objet TrustedScriptURL est accepté par register() à la place d'une chaîne.
  return (path) => (policy ? (policy.createScriptURL(path) as string) : check(path))
}

/**
 * Mode mock seulement : politique « default » pour les bibliothèques qui passent une chaîne (enregistrement du worker
 * MSW). Elle n'accepte que /mockServiceWorker.js. Jamais appelée par le build de production.
 */
export function installMockDefaultPolicy(): void {
  const f = factory()
  if (!f) return
  f.createPolicy('default', {
    createScriptURL: (input) => {
      const u = new URL(input, window.location.href)
      if (u.origin !== window.location.origin || u.pathname !== '/mockServiceWorker.js') {
        throw new TypeError(`URL de script refusée : ${u.pathname}`)
      }
      return input
    },
  })
}
