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

  /** Origine de la page pour résoudre les URL relatives (www de la PWA). */
  const PAGE_ORIGIN = 'https://www.medimage.test'

  /**
   * Attributs qui portent une URL (HTML et SVG) ; srcset, imagesrcset, ping et archive en portent plusieurs.
   * Liste d'autorisation : chaque URL est analysée par `new URL(valeur, origine de la page)` (comme le navigateur :
   * espaces de tête et de fin retirés, tabulations et retours à la ligne supprimés, entités déjà décodées par
   * DOMParser) et n'est acceptée que si elle est en https: et de **même origine**. Tout autre schéma (javascript:, data:,
   * vbscript:, blob:, http:…) ou toute autre origine (https://… ou //…) est refusé. Aucun cas légitime d'URL https
   * externe dans index.html : aucune n'est autorisée.
   */
  const URL_ATTRIBUTES = new Set([
    'href', 'src', 'action', 'formaction', 'srcset', 'imagesrcset', 'poster', 'data', 'cite', 'background', 'longdesc',
    'manifest', 'ping', 'codebase', 'archive', 'icon', 'lowsrc', 'dynsrc', 'xlink:href', 'xml:base', 'itemtype',
  ])

  /** URL contenues dans la valeur d'un attribut URL (plusieurs pour srcset, imagesrcset, ping, archive). */
  function urlsOf(name: string, value: string): string[] {
    if (name === 'srcset' || name === 'imagesrcset') {
      return value.split(',').map((candidate) => candidate.trim().split(/\s+/)[0] ?? '').filter((u) => u !== '')
    }
    if (name === 'ping' || name === 'archive') return value.split(/[\s,]+/).filter((u) => u !== '')
    return [value]
  }

  /**
   * Vrai seulement pour une URL https: de même origine que la page. Le schéma est exigé en plus de l'origine : l'origine
   * d'une URL blob: est celle qu'elle contient (blob:https://www.medimage.test/… a l'origine de la page).
   */
  function isSameOrigin(value: string): boolean {
    try {
      const u = new URL(value, `${PAGE_ORIGIN}/`)
      return u.protocol === 'https:' && u.origin === PAGE_ORIGIN
    } catch {
      return false
    }
  }

  /**
   * Analyse HTML (DOMParser, comme le navigateur : casse, espaces et attributs sans guillemets compris) : problèmes de
   * CSP d'un document. Un seul script, externe, de même origine, de type module, sans contenu ; aucun élément style,
   * aucun attribut style ni gestionnaire on*, aucune URL hors de l'origine de la page, ni iframe, object, embed, base
   * ou redirection meta.
   */
  function inlineProblems(html: string): string[] {
    const doc = new DOMParser().parseFromString(html, 'text/html')
    const problems: string[] = []
    const scripts = [...doc.querySelectorAll('script')]
    if (scripts.length !== 1) problems.push(`${scripts.length} éléments script au lieu d'un`)
    for (const s of scripts) {
      const src = s.getAttribute('src')
      if (src === null || src.trim() === '') problems.push('script sans src')
      if (s.getAttribute('type') !== 'module') problems.push('script qui n’est pas un module')
      if ((s.textContent ?? '').trim() !== '') problems.push('script inline')
    }
    if (doc.querySelectorAll('style').length > 0) problems.push('élément style')
    if (doc.querySelectorAll('iframe, object, embed, base').length > 0) problems.push('iframe, object, embed ou base')
    for (const meta of doc.querySelectorAll('meta[http-equiv]')) {
      if ((meta.getAttribute('http-equiv') ?? '').trim().toLowerCase() === 'refresh') problems.push('redirection meta')
    }
    for (const el of doc.querySelectorAll('*')) {
      for (const attr of [...el.attributes]) {
        const name = attr.name.toLowerCase()
        if (name.startsWith('on')) problems.push(`gestionnaire ${name} sur ${el.tagName}`)
        if (name === 'style') problems.push(`attribut style sur ${el.tagName}`)
        if (URL_ATTRIBUTES.has(name)) {
          for (const u of urlsOf(name, attr.value)) {
            if (!isSameOrigin(u)) problems.push(`URL hors de l'origine de la page (${name}) sur ${el.tagName} : ${u}`)
          }
        }
      }
    }
    return problems
  }

  it('index.html : aucun script ni style inline, aucun gestionnaire on* (analyse HTML)', () => {
    expect(inlineProblems(read('index.html'))).toEqual([])
  })

  it('analyse HTML : détecte majuscules, espaces, attributs sans guillemets et scripts en trop', () => {
    const ok = '<!doctype html><html><head></head><body><script type="module" src="/src/main.tsx"></script></body></html>'
    expect(inlineProblems(ok)).toEqual([])
    const hostile = [
      ok.replace('</body>', '<SCRIPT>alert(1)</SCRIPT></body>'),
      ok.replace('</body>', '<script >alert(1)</script ></body>'),
      ok.replace('></script>', '>alert(1)</script>'),
      ok.replace('src="/src/main.tsx"', 'src="https://cdn.exemple.test/x.js"'),
      ok.replace('src="/src/main.tsx"', 'src="//cdn.exemple.test/x.js"'),
      ok.replace('type="module" ', ''),
      ok.replace('<body>', '<body ONLOAD=alert(1)>'),
      ok.replace('<body>', '<body><div OnClick="x()">x</div>'),
      ok.replace('<head>', '<head><STYLE>p{}</STYLE>'),
      ok.replace('<body>', '<body><p STYLE=color:red>x</p>'),
      ok.replace('<body>', '<body><a href=" JavaScript:alert(1)">x</a>'),
      ok.replace('<body>', '<body><iframe src="/x"></iframe>'),
      ok.replace('<head>', '<head><base href="https://evil.example/">'),
      ok.replace('<head>', '<head><meta http-equiv="Refresh" content="0;url=/x">'),
    ]
    for (const h of hostile) expect(inlineProblems(h), h).not.toEqual([])
  })

  it('analyse HTML : URL acceptées seulement de même origine (liste d’autorisation, tout autre schéma refusé)', () => {
    const ok = '<!doctype html><html><head></head><body><script type="module" src="/src/main.tsx"></script></body></html>'
    const withLink = (attrs: string) => ok.replace('<body>', `<body><a ${attrs}>x</a>`)
    // Même origine : acceptées (relative, absolue, ancre, requête, srcset de même origine).
    for (const good of ['href="/connexion"', 'href="connexion"', 'href="#contenu"', 'href="?a=1"',
      `href="${PAGE_ORIGIN}/aide"`]) {
      expect(inlineProblems(withLink(good)), good).toEqual([])
    }
    expect(inlineProblems(ok.replace('<body>', '<body><img alt="" srcset="/a.png 1x, /b.png 2x">'))).toEqual([])
    const hostileUrls = [
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox(1)',
      'javascript:alert(1)',
      'JaVaScRiPt:alert(1)',
      ' javascript:alert(1)',
      'java\tscript:alert(1)',
      'java\nscript:alert(1)',
      '&#106;avascript:alert(1)',
      '&#x6A;avascript&#58;alert(1)',
      '//site-etranger.example/x',
      'https://site-etranger.example/x',
      'http://www.medimage.test/x',
      'blob:https://www.medimage.test/1',
      '\u0001javascript:alert(1)',
    ]
    for (const u of hostileUrls) {
      for (const html of [
        withLink(`href="${u}"`),
        ok.replace('<body>', `<body><form action="${u}"><button formaction="${u}">x</button></form>`),
        ok.replace('<body>', `<body><img alt="" src="${u}">`),
        ok.replace('src="/src/main.tsx"', `src="${u}"`),
      ]) {
        expect(inlineProblems(html), JSON.stringify(html)).not.toEqual([])
      }
    }
    // srcset avec une URL étrangère, en deuxième candidat ou seule ; poster et data.
    for (const html of [
      ok.replace('<body>', '<body><img alt="" srcset="/a.png 1x, https://site-etranger.example/b.png 2x">'),
      ok.replace('<body>', '<body><img alt="" srcset="//site-etranger.example/b.png">'),
      ok.replace('<head>', '<head><link rel="preload" as="image" imagesrcset="/a.png 1x, data:image/png;base64,AA 2x">'),
      ok.replace('<body>', '<body><video poster="javascript:alert(1)"></video>'),
      ok.replace('<body>', '<body><svg><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>'),
    ]) {
      expect(inlineProblems(html), html).not.toEqual([])
    }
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
