/**
 * Source unique des en-têtes de sécurité de la PWA (SEC-W01 ; menaces MT19 et MT32 de la Partie C).
 *
 * Utilisée par :
 *  - vite.config.ts : en-têtes de `vite preview` (build testé par Playwright avec la même CSP qu'en production) ;
 *  - scripts-dev/generate-headers-cli.ts : fichiers jboss-cli `security/www-headers.*.cli` appliqués par Undertow ;
 *  - tests/unit/security-headers.test.ts : les fichiers .cli générés sont à jour.
 *
 * `default-src 'self'` seul bloquerait les appels vers les hôtes api et iam (origines distinctes de www) : connect-src
 * et form-action les nomment explicitement. Les aperçus PNG sont chargés par fetch authentifié puis affichés par une
 * URL blob: (img-src blob:). Aucun script ni style inline : ni 'unsafe-inline' ni 'unsafe-eval'.
 * X-Content-Type-Options: nosniff est déjà posé sur l'hôte www par scripts/wildfly/default-host.cli (filtre
 * content-type-options) ; il est repris ici pour `vite preview` seulement.
 */
export interface Origins {
  /** Origine de l'hôte api, par exemple https://api.medimage.localhost */
  readonly api: string
  /** Origine de l'hôte iam, par exemple https://iam.medimage.localhost */
  readonly iam: string
}

export function contentSecurityPolicy(o: Origins): string {
  const connect = unique(["'self'", o.api, o.iam])
  const form = unique(["'self'", o.iam])
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' blob:",
    "font-src 'self'",
    `connect-src ${connect.join(' ')}`,
    "worker-src 'self'",
    "manifest-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    `form-action ${form.join(' ')}`,
    "frame-ancestors 'none'",
  ].join('; ')
}

/** En-têtes appliqués par Undertow sur l'hôte www (hors nosniff, déjà présent côté scripts). */
export function undertowHeaders(o: Origins): ReadonlyArray<readonly [name: string, value: string]> {
  return [
    ['Content-Security-Policy', contentSecurityPolicy(o)],
    ['Referrer-Policy', 'no-referrer'],
    ['Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()'],
    ['Cross-Origin-Opener-Policy', 'same-origin'],
  ]
}

/** En-têtes de `vite preview` : ceux d'Undertow plus nosniff. */
export function previewHeaders(o: Origins): Record<string, string> {
  const h: Record<string, string> = { 'X-Content-Type-Options': 'nosniff' }
  for (const [n, v] of undertowHeaders(o)) h[n] = v
  return h
}

function unique(values: string[]): string[] {
  return [...new Set(values)]
}

/** Nom du filtre Undertow d'un en-tête (minuscules, tirets). */
export function filterName(header: string): string {
  return `pwa-${header.toLowerCase()}`
}

/** Fichier jboss-cli idempotent qui ajoute les filtres response-header sur l'hôte par défaut (www). */
export function jbossCli(domain: string, generatedFrom: string): string {
  const o: Origins = { api: `https://api.${domain}`, iam: `https://iam.${domain}` }
  const lines: string[] = [
    `# GÉNÉRÉ par scripts-dev/generate-headers-cli.ts depuis security/headers.ts (${generatedFrom}) : ne pas modifier à la main.`,
    '# En-têtes de sécurité de la PWA sur l\'hôte www (default-host) : SEC-W01.',
    '# CSP stricte (default-src \'self\', sans script inline), frame-ancestors \'none\', Referrer-Policy: no-referrer.',
    '# X-Content-Type-Options: nosniff est déjà posé par scripts/wildfly/default-host.cli (filtre content-type-options).',
    '# À appliquer après default-host.cli (jboss-cli.sh --connect --file=...). Idempotent : un filtre existant est laissé.',
  ]
  for (const [name, value] of undertowHeaders(o)) {
    const f = filterName(name)
    if (value.includes('"')) throw new Error(`guillemet interdit dans ${name}`)
    lines.push(
      `if (outcome != success) of /subsystem=undertow/configuration=filter/response-header=${f}:read-resource`,
      '    batch',
      `    /subsystem=undertow/configuration=filter/response-header=${f}:add(header-name=${name},header-value="${value}")`,
      `    /subsystem=undertow/server=default-server/host=default-host/filter-ref=${f}:add(predicate="true")`,
      '    run-batch',
      'end-if',
    )
  }
  return lines.join('\n') + '\n'
}

/** Fichiers générés : domaine de développement (scripts/wildfly/dev.properties) et gabarit de production. */
export const CLI_TARGETS: ReadonlyArray<{ file: string; domain: string; from: string }> = [
  { file: 'security/www-headers.dev.cli', domain: 'medimage.localhost', from: 'domaine de scripts/wildfly/dev.properties' },
  {
    file: 'security/www-headers.prod.cli',
    domain: '@MIT_DOMAIN@',
    from: 'gabarit : @MIT_DOMAIN@ à remplacer comme dans scripts/wildfly/prod.properties',
  },
]
