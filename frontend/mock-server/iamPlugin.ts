import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Connect, Plugin } from 'vite'
import { bearerOf, MockIam, parseCookies } from '../src/mocks/iamCore.ts'

/**
 * Mode « mock » : iam simulé par le serveur Vite (dev et preview), sur l'origine de la PWA (VITE_IAM_ORIGIN=self).
 * /oauth/authorize reçoit la vraie navigation de formulaire et répond 303 vers /connexion/retour ; /oauth/token
 * pose un vrai cookie HttpOnly de rafraîchissement ; comptes et activation : mêmes données que la connexion. Jamais présent dans le build de production.
 */
const MAX_BODY = 16 * 1024

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => {
      size += c.length
      if (size > MAX_BODY) reject(new Error('corps trop grand'))
      else chunks.push(c)
    })
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

export function mockIamPlugin(): Plugin {
  const iam = new MockIam()
  const middleware: Connect.NextHandleFunction = (req, res: ServerResponse, next) => {
    const [path, query] = (req.url ?? '').split('?')
    const routes = ['/oauth/authorize', '/oauth/token', '/oauth/revoke', '/reauth', '/activation/debut', '/activation/fin']
    const accounts = path === '/admin/comptes' || path?.startsWith('/admin/comptes/')
    if (!path || (!accounts && (req.method !== 'POST' || !routes.includes(path)))) return next()
    void readBody(req).then(
      (raw) => {
        const form = new URLSearchParams(raw)
        const cookies = parseCookies(req.headers.cookie)
        const bearer = bearerOf(req.headers.authorization)
        const r = accounts
          ? iam.admin(req.method ?? '', path, new URLSearchParams(query), bearer, raw)
          : path === '/activation/debut' || path === '/activation/fin'
            ? iam.activation(path === '/activation/debut' ? 'debut' : 'fin', raw)
            : path === '/oauth/authorize'
            ? iam.authorize(form)
            : path === '/oauth/token'
              ? iam.token(form, cookies)
              : path === '/reauth'
                ? iam.reauth(bearer, form)
                : iam.revoke(bearer, cookies)
        res.statusCode = r.status
        for (const [k, v] of Object.entries(r.headers ?? {})) res.setHeader(k, v)
        if (r.location) res.setHeader('Location', r.location)
        if (r.setCookie) res.setHeader('Set-Cookie', r.setCookie)
        res.end(r.body ?? '')
      },
      () => {
        res.statusCode = 413
        res.end()
      },
    )
  }
  return {
    name: 'medimage-mock-iam',
    configureServer(server) {
      server.middlewares.use(middleware)
    },
    configurePreviewServer(server) {
      server.middlewares.use(middleware)
    },
  }
}
