import { http, HttpResponse } from 'msw'
import { bearerOf, MockIam, parseCookies, REFRESH_COOKIE } from './iamCore'

/**
 * iam simulé pour Vitest (msw/node). Le moteur de cookies de jsdom n'intervient pas : le cookie HttpOnly de
 * rafraîchissement est tenu ici dans une « boîte à cookies » de test, comme le ferait le navigateur.
 */
export function createIamHandlers(iamOrigin: string, iam: MockIam) {
  const jar: Record<string, string> = {}
  function respond(r: ReturnType<MockIam['token']>) {
    for (const c of r.setCookie ?? []) {
      const [pair] = c.split(';')
      const i = pair?.indexOf('=') ?? -1
      if (pair && i > 0) {
        const name = pair.slice(0, i)
        const value = pair.slice(i + 1)
        if (value) jar[name] = value
        else delete jar[name]
      }
    }
    return new HttpResponse(r.body ?? null, { status: r.status, headers: r.headers ?? {} })
  }
  const admin = async ({ request }: { request: Request }) => {
    const url = new URL(request.url)
    const bearer = bearerOf(request.headers.get('Authorization'))
    return respond(iam.admin(request.method, url.pathname, url.searchParams, bearer, await request.text()))
  }
  const cookies = (req: Request) => ({ ...parseCookies(req.headers.get('Cookie')), ...jar })
  return {
    jar,
    hasRefreshCookie: () => REFRESH_COOKIE in jar,
    handlers: [
      http.post(`${iamOrigin}/oauth/token`, async ({ request }) =>
        respond(iam.token(new URLSearchParams(await request.text()), cookies(request))),
      ),
      http.post(`${iamOrigin}/reauth`, async ({ request }) =>
        respond(iam.reauth(bearerOf(request.headers.get('Authorization')), new URLSearchParams(await request.text()))),
      ),
      http.post(`${iamOrigin}/oauth/revoke`, ({ request }) =>
        respond(iam.revoke(bearerOf(request.headers.get('Authorization')), cookies(request))),
      ),
      http.get(`${iamOrigin}/admin/comptes`, admin),
      http.post(`${iamOrigin}/admin/comptes`, admin),
      http.patch(`${iamOrigin}/admin/comptes/:compteId`, admin),
      http.post(`${iamOrigin}/admin/comptes/:compteId/activation`, admin),
      http.post(`${iamOrigin}/admin/comptes/:compteId/second-facteur`, admin),
      http.post(`${iamOrigin}/admin/comptes/:compteId/mot-de-passe`, admin),
      http.post(`${iamOrigin}/activation/debut`, async ({ request }) => respond(iam.activation('debut', await request.text()))),
      http.post(`${iamOrigin}/activation/fin`, async ({ request }) => respond(iam.activation('fin', await request.text()))),
    ],
  }
}
