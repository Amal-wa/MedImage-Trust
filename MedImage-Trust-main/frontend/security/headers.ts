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
 * URL blob: (img-src blob:). Aucun script ni style inline : ni 'unsafe-inline' ni 'unsafe-eval'. Trusted Types
 * (require-trusted-types-for 'script') : toute affectation de chaîne à un point d'injection DOM (innerHTML, src de
 * script, enregistrement d'un service worker…) est refusée hors d'une politique déclarée (src/sw/register.ts).
 * Cross-Origin-Resource-Policy: same-origin : les fichiers de www ne sont pas chargeables par un autre site.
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
    "require-trusted-types-for 'script'",
  ].join('; ')
}

/** En-têtes appliqués par Undertow sur l'hôte www (hors nosniff, déjà présent côté scripts). */
export function undertowHeaders(o: Origins): ReadonlyArray<readonly [name: string, value: string]> {
  return [
    ['Content-Security-Policy', contentSecurityPolicy(o)],
    ['Referrer-Policy', 'no-referrer'],
    ['Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()'],
    ['Cross-Origin-Opener-Policy', 'same-origin'],
    ['Cross-Origin-Resource-Policy', 'same-origin'],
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

/**
 * Fichier jboss-cli idempotent pour l'hôte par défaut (www) : chaque filtre response-header est créé s'il manque,
 * sinon sa valeur est remplacée (write-attribute sur header-value) ; jamais laissé tel quel. Le filter-ref est ajouté
 * s'il manque. Appliqué par scripts/install-wildfly.sh (configure_wildfly), avant le rechargement final.
 */
export function jbossCli(domain: string, generatedFrom: string): string {
  const o: Origins = { api: `https://api.${domain}`, iam: `https://iam.${domain}` }
  const lines: string[] = [
    `# GÉNÉRÉ par scripts-dev/generate-headers-cli.ts depuis security/headers.ts (${generatedFrom}) : ne pas modifier à la main.`,
    '# En-têtes de sécurité de la PWA sur l\'hôte www (default-host) : SEC-W01.',
    '# CSP stricte (default-src \'self\', sans script inline, Trusted Types), frame-ancestors \'none\', Referrer-Policy: no-referrer.',
    '# X-Content-Type-Options: nosniff est déjà posé par scripts/wildfly/default-host.cli (filtre content-type-options).',
    '# Appliqué par scripts/install-wildfly.sh après default-host.cli. Idempotent : un filtre existant reçoit la valeur courante.',
  ]
  for (const [name, value] of undertowHeaders(o)) {
    const f = filterName(name)
    if (value.includes('"')) throw new Error(`guillemet interdit dans ${name}`)
    const filter = `/subsystem=undertow/configuration=filter/response-header=${f}`
    const ref = `/subsystem=undertow/server=default-server/host=default-host/filter-ref=${f}`
    lines.push(
      `if (outcome != success) of ${filter}:read-resource`,
      `    ${filter}:add(header-name=${name},header-value="${value}")`,
      'else',
      `    ${filter}:write-attribute(name=header-value,value="${value}")`,
      'end-if',
      `if (outcome != success) of ${ref}:read-resource`,
      `    ${ref}:add(predicate="true")`,
      'end-if',
    )
  }
  return lines.join('\n') + '\n'
}

/** Clé du domaine de l'hôte par défaut dans scripts/wildfly/<env>.properties. */
const DOMAIN_KEY = 'default.domains'

/**
 * Domaine de développement lu dans scripts/wildfly/dev.properties (un seul endroit). En production, le gabarit garde
 * @MIT_DOMAIN@, remplacé par install-wildfly.sh avec la variable MIT_DOMAIN, comme prod.properties.
 */
export function devDomain(propertiesText: string): string {
  const line = propertiesText.split(/\r?\n/).find((l) => l.startsWith(`${DOMAIN_KEY}=`))
  const value = line?.slice(DOMAIN_KEY.length + 1).trim()
  if (!value || !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value)) {
    throw new Error(`${DOMAIN_KEY} absent ou invalide dans dev.properties`)
  }
  return value
}

/** Fichier des propriétés de développement, relatif à frontend/. */
export const DEV_PROPERTIES = '../scripts/wildfly/dev.properties'

/** Fichiers générés : domaine de développement (lu dans dev.properties) et gabarit de production. */
export function cliTargets(devPropertiesText: string): ReadonlyArray<{ file: string; domain: string; from: string }> {
  return [
    {
      file: 'security/www-headers.dev.cli',
      domain: devDomain(devPropertiesText),
      from: `domaine lu dans scripts/wildfly/dev.properties (${DOMAIN_KEY})`,
    },
    {
      file: 'security/www-headers.prod.cli',
      domain: '@MIT_DOMAIN@',
      from: 'gabarit : @MIT_DOMAIN@ remplacé par install-wildfly.sh, comme dans prod.properties',
    },
  ]
}
