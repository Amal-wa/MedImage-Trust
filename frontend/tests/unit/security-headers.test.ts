import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  cliTargets,
  contentSecurityPolicy,
  DEV_PROPERTIES,
  devDomain,
  jbossCli,
  previewHeaders,
  undertowHeaders,
} from '../../security/headers'
import { isNetworkOnly, PRECACHE_GLOBS } from '../../src/sw/policy'

const read = (p: string) => readFileSync(join(process.cwd(), p), 'utf8')

describe('T-SEC-W01 CSP stricte et en-têtes fournis à Undertow', () => {
  const o = { api: 'https://api.medimage.localhost', iam: 'https://iam.medimage.localhost' }
  const csp = contentSecurityPolicy(o)

  it('default-src self, frame-ancestors none, aucun script ni style inline, aucun eval', () => {
    expect(csp).toContain("default-src 'self'")
    expect(csp).toContain("script-src 'self'")
    expect(csp).toContain("frame-ancestors 'none'")
    expect(csp).toContain("object-src 'none'")
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|unsafe-hashes|\*/)
    expect(csp).toContain(`connect-src 'self' ${o.api} ${o.iam}`)
    expect(csp).toContain(`form-action 'self' ${o.iam}`)
    expect(csp).toContain("require-trusted-types-for 'script'")
  })

  it('Referrer-Policy no-referrer ; nosniff en preview', () => {
    const h = Object.fromEntries(undertowHeaders(o))
    expect(h['Referrer-Policy']).toBe('no-referrer')
    expect(h['Cross-Origin-Resource-Policy']).toBe('same-origin')
    expect(h['Cross-Origin-Opener-Policy']).toBe('same-origin')
    expect(previewHeaders(o)['X-Content-Type-Options']).toBe('nosniff')
  })

  it('les fichiers jboss-cli de security/ sont à jour (npm run security:cli)', () => {
    for (const t of cliTargets(read(DEV_PROPERTIES))) expect(read(t.file)).toBe(jbossCli(t.domain, t.from))
    expect(read('security/www-headers.dev.cli')).toContain('header-name=Content-Security-Policy')
  })

  it('domaine : celui de dev.properties en dev, @MIT_DOMAIN@ en prod (un seul endroit)', () => {
    expect(devDomain(read(DEV_PROPERTIES))).toBe('medimage.localhost')
    expect(read('security/www-headers.dev.cli')).toContain('https://api.medimage.localhost')
    expect(read('security/www-headers.prod.cli')).toContain('https://api.@MIT_DOMAIN@')
    expect(read('security/www-headers.prod.cli')).not.toContain('medimage.localhost')
    expect(() => devDomain('autre=1')).toThrow()
  })

  it('jboss-cli : un filtre existant est mis à jour (write-attribute), jamais laissé tel quel', () => {
    const cli = jbossCli('exemple.test', 'test')
    for (const [name, value] of undertowHeaders({ api: 'https://api.exemple.test', iam: 'https://iam.exemple.test' })) {
      const f = `/subsystem=undertow/configuration=filter/response-header=pwa-${name.toLowerCase()}`
      expect(cli).toContain(`${f}:add(header-name=${name},header-value="${value}")`)
      expect(cli).toContain(`${f}:write-attribute(name=header-value,value="${value}")`)
    }
    expect(cli.match(/^else$/gm)?.length).toBe(undertowHeaders({ api: '', iam: '' }).length)
  })

  it('index.html : aucun script ni style inline, aucun gestionnaire on*', () => {
    const html = read('index.html')
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)]
    expect(scripts.length).toBe(1)
    for (const [, attrs, body] of scripts) {
      expect(attrs).toMatch(/src=/)
      expect(body?.trim()).toBe('')
    }
    expect(html).not.toMatch(/<style|style=|\son[a-z]+=/i)
  })
})

describe('T-SEC04 service worker : précache de l’app shell seul, /api et images en réseau seul', () => {
  const req = (destination: string) => ({ destination }) as Request
  it('précache : HTML, JS, CSS et manifeste ; aucune image', () => {
    expect(PRECACHE_GLOBS).toEqual(['**/*.{js,css,html,webmanifest}'])
    expect(PRECACHE_GLOBS.join()).not.toMatch(/png|jpe?g|svg|dcm|webp|gif/)
  })
  it('réseau seul : /api, autres origines (api, iam), toutes les images', () => {
    const same = (p: string, d = '') => isNetworkOnly({ url: new URL(`https://www.x${p}`), request: req(d), sameOrigin: true })
    expect(same('/api/images')).toBe(true)
    expect(same('/assets/a.png', 'image')).toBe(true)
    expect(isNetworkOnly({ url: new URL('https://api.x/api/reception/1/apercu'), request: req('image'), sameOrigin: false })).toBe(true)
    expect(isNetworkOnly({ url: new URL('https://iam.x/oauth/token'), request: req(''), sameOrigin: false })).toBe(true)
    expect(same('/assets/index.js', 'script')).toBe(false)
  })
  it('vite.config.ts applique cette politique (NetworkOnly, no-store, injectRegister false)', () => {
    const cfg = read('vite.config.ts')
    expect(cfg).toContain('globPatterns: PRECACHE_GLOBS')
    expect(cfg).toContain('urlPattern: isNetworkOnly')
    expect(cfg).toContain("handler: 'NetworkOnly'")
    expect(cfg).toContain("fetchOptions: { cache: 'no-store' }")
    expect(cfg).toContain('injectRegister: false')
    // Trusted Types : aucun importScripts dans sw.js (runtime Workbox inclus).
    expect(cfg).toContain('inlineWorkboxRuntime: true')
  })
})
