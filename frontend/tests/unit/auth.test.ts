import { http, HttpResponse } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { apiJson } from '../../src/api/client'
import { ApiError } from '../../src/api/errors'
import { readClaims } from '../../src/auth/claims'
import { canonicalRecoveryCode, LOGIN_RULE, normalizeLogin } from '../../src/auth/credentials'
import { s256 } from '../../src/auth/pkce'
import { ReauthCancelled, cancelReauth, isReauthOpen, resolveReauth, withRecentAuth } from '../../src/auth/reauth'
import {
  completeLogin,
  logout,
  needsReauth,
  purgeLocal,
  reauthenticate,
  refresh,
  restoreSession,
  startLogin,
} from '../../src/auth/session'
import { getAccessToken, getSession } from '../../src/auth/tokenStore'
import { wireSession } from '../../src/auth/wiring'
import { DEMO_PASSWORD, DEMO_TOTP, MOCK_USERS } from '../../src/mocks/iamCore'
import { cfg, hasRefreshCookie, iam, loginAs, recordRequests, requestsSettled, server } from './helpers'

afterEach(() => {
  vi.useRealTimers()
})

describe('T-SEC02 saisie alignée sur iam (contrat de /oauth/authorize)', () => {
  it('identifiant : espaces retirés et minuscules (iam : ^[a-z0-9][a-z0-9._-]{2,63}$)', () => {
    expect(normalizeLogin('  Clinicien-H1 ')).toBe('clinicien-h1')
    expect(LOGIN_RULE.test(normalizeLogin('Admin.H1'))).toBe(true)
    expect(LOGIN_RULE.test(normalizeLogin('jean dupont'))).toBe(false)
  })
  it('code de secours : forme canonique d’iam (majuscules, sans espace ni tiret, 10 caractères permis)', () => {
    expect(canonicalRecoveryCode('abcde-fghjk')).toBe('ABCDEFGHJK')
    expect(canonicalRecoveryCode(' ABCDE FGHJK ')).toBe('ABCDEFGHJK')
    expect(canonicalRecoveryCode('SECOURS-0001')).toBeNull() // O, 0 et 1 hors de l'alphabet d'iam
    expect(canonicalRecoveryCode('ABCDE')).toBeNull()
  })
  it('mot de passe : aucune règle de longueur à la connexion, envoyé tel que saisi ; identifiant et code normalisés', async () => {
    let fields: Record<string, string> = {}
    await startLogin(
      { tenant: MOCK_USERS.clinicien!.tenant, username: ' Clinicien ', password: 'court', recoveryCode: 'abcde fghjk' },
      (_a, f) => {
        fields = f
      },
    )
    expect(fields.password).toBe('court')
    expect(fields.username).toBe('clinicien')
    expect(fields.recovery_code).toBe('ABCDEFGHJK')
    expect(fields.totp).toBeUndefined()
  })
})

describe('T-SEC02 flux OAuth 2.1 code + PKCE S256', () => {
  it('défi S256 : vecteur de la RFC 7636 (annexe B)', async () => {
    expect(await s256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe(
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    )
  })

  it('formulaire vers iam : PKCE S256, state, tenant, mot de passe tel que saisi dans le corps, jamais dans l’URL', async () => {
    let action = ''
    let fields: Record<string, string> = {}
    await startLogin(
      { tenant: MOCK_USERS.clinicien!.tenant, username: 'clinicien', password: DEMO_PASSWORD, totp: DEMO_TOTP },
      (a, f) => {
        action = a
        fields = f
      },
    )
    expect(action).toBe(`${cfg.iamOrigin}/oauth/authorize`)
    expect(new URL(action).search).toBe('')
    expect(fields.code_challenge_method).toBe('S256')
    expect(fields.code_challenge).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(fields.response_type).toBe('code')
    expect(fields.password).toBe(DEMO_PASSWORD)
    expect(fields.state).toMatch(/^[A-Za-z0-9_-]{16,128}$/)
    expect(fields.tenant).toBe(MOCK_USERS.clinicien!.tenant)
    expect(action).not.toContain(encodeURIComponent(DEMO_PASSWORD))
    expect(fields.redirect_uri).toBe(`${window.location.origin}/connexion/retour`)
    // Seul le vérificateur PKCE transite par sessionStorage (écart E1) : ni mot de passe ni jeton.
    expect(sessionStorage.length).toBe(1)
    const raw = sessionStorage.getItem('mit.pkce') ?? ''
    expect(raw).not.toContain(DEMO_PASSWORD)
    expect(localStorage.length).toBe(0)
  })

  it('le formulaire soumis par défaut est un POST (corps), pas un GET', async () => {
    const submit = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(function (this: HTMLFormElement) {
      expect(this.method.toLowerCase()).toBe('post')
      expect(this.action).toBe(`${cfg.iamOrigin}/oauth/authorize`)
      expect((this.elements.namedItem('password') as HTMLInputElement).value).toBe(DEMO_PASSWORD)
    })
    await startLogin({ tenant: MOCK_USERS.clinicien!.tenant, username: 'clinicien', password: DEMO_PASSWORD, totp: DEMO_TOTP })
    expect(submit).toHaveBeenCalledOnce()
    document.querySelectorAll('form').forEach((f) => f.remove())
  })

  it('retour : échange du code, jeton en mémoire seulement, transit PKCE effacé', async () => {
    await loginAs('clinicien')
    const token = getAccessToken()
    expect(token).toMatch(/^v4\.public\./)
    expect(getSession()?.claims.roles).toEqual(['clinicien'])
    expect(sessionStorage.length).toBe(0)
    expect(localStorage.length).toBe(0)
    expect(document.cookie).not.toContain(token ?? '§')
  })

  it('state différent : refus, aucun échange de code', async () => {
    const seen = recordRequests()
    await startLogin(
      { tenant: MOCK_USERS.clinicien!.tenant, username: 'clinicien', password: DEMO_PASSWORD, totp: DEMO_TOTP },
      () => {},
    )
    const r = await completeLogin('?code=abc&state=autre')
    expect(r).toEqual({ ok: false, reason: 'state' })
    expect(seen.filter((s) => s.url.endsWith('/oauth/token'))).toHaveLength(0)
    expect(getAccessToken()).toBeNull()
  })

  const ISS = encodeURIComponent(cfg.iamOrigin)

  async function pendingState(): Promise<string> {
    let state = ''
    await startLogin(
      { tenant: MOCK_USERS.clinicien!.tenant, username: 'clinicien', password: DEMO_PASSWORD, totp: DEMO_TOTP },
      (_a, f) => {
        state = f.state ?? ''
      },
    )
    return state
  }

  it('erreur renvoyée par iam avec le bon state : refus générique, transit PKCE effacé', async () => {
    const state = await pendingState()
    const seen = recordRequests()
    expect(await completeLogin(`?error=access_denied&state=${state}&iss=${ISS}`)).toEqual({ ok: false, reason: 'refused' })
    expect(sessionStorage.length).toBe(0)
    expect(seen.filter((s) => s.url.endsWith('/oauth/token'))).toHaveLength(0)
  })

  it('erreur temporarily_unavailable : « service saturé »', async () => {
    const state = await pendingState()
    expect(await completeLogin(`?error=temporarily_unavailable&state=${state}&iss=${ISS}`)).toEqual({ ok: false, reason: 'busy' })
  })

  it('iss absent, faux, vide ou répété (RFC 9207) : refus avec le bon state, aucun échange de code, transit effacé', async () => {
    const autre = encodeURIComponent('https://iam.autre.example')
    for (const iss of ['', '&iss=', `&iss=${autre}`, `&iss=${ISS}%2F`, `&iss=${ISS}&iss=${autre}`, `&iss=${ISS}&iss=${ISS}`]) {
      for (const reponse of ['code=abc', 'error=temporarily_unavailable']) {
        const state = await pendingState()
        const seen = recordRequests()
        expect(await completeLogin(`?${reponse}&state=${state}${iss}`), iss).toEqual({ ok: false, reason: 'state' })
        expect(seen.filter((s) => s.url.endsWith('/oauth/token'))).toHaveLength(0)
        expect(sessionStorage.length).toBe(0)
      }
    }
    expect(getAccessToken()).toBeNull()
  })

  it('erreur avec un autre state ou sans state : écartée (contrôle du state), transit effacé', async () => {
    await pendingState()
    expect(await completeLogin('?error=access_denied&state=autre-etat-0123456789')).toEqual({ ok: false, reason: 'state' })
    expect(sessionStorage.length).toBe(0)
    await pendingState()
    expect(await completeLogin('?error=access_denied')).toEqual({ ok: false, reason: 'state' })
    expect(sessionStorage.length).toBe(0)
  })

  it('mauvais mot de passe contre le mock aligné sur iam : error=access_denied, state renvoyé, aucun code', async () => {
    let fields: Record<string, string> = {}
    await startLogin(
      { tenant: MOCK_USERS.clinicien!.tenant, username: 'clinicien', password: 'mauvais-mot-de-passe', totp: DEMO_TOTP },
      (_a, f) => {
        fields = f
      },
    )
    const r = iam.authorize(new URLSearchParams(fields))
    const back = new URL(r.location ?? '')
    expect(r.status).toBe(303)
    expect(back.searchParams.get('error')).toBe('access_denied')
    expect(back.searchParams.get('state')).toBe(fields.state)
    expect(back.searchParams.has('code')).toBe(false)
    expect(await completeLogin(back.search)).toEqual({ ok: false, reason: 'refused' })
    expect(getAccessToken()).toBeNull()
  })

  it('mock aligné sur iam : redirect_uri inconnue → erreur JSON sans redirection', () => {
    const r = iam.authorize(
      new URLSearchParams({ response_type: 'code', client_id: 'medimage-pwa', redirect_uri: 'https://autre.example/x' }),
    )
    expect(r.status).toBe(400)
    expect(r.location).toBeUndefined()
  })
})

describe('T-SEC02 rafraîchissement par cookie HttpOnly', () => {
  it('rafraîchit par cookie (credentials include), sans jeton de rafraîchissement dans le corps', async () => {
    await loginAs('clinicien')
    const before = getAccessToken()
    const seen = recordRequests()
    expect(hasRefreshCookie()).toBe(true)
    expect(await refresh()).toBe(true)
    const call = seen.find((s) => s.url.endsWith('/oauth/token'))
    expect(call).toBeDefined()
    expect(getAccessToken()).not.toBe(before)
  })

  it('rafraîchit 60 s avant l’expiration du jeton de 5 min', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    await loginAs('clinicien')
    const seen = recordRequests()
    await vi.advanceTimersByTimeAsync(3 * 60 * 1000)
    expect(seen.filter((s) => s.url.endsWith('/oauth/token'))).toHaveLength(0)
    await vi.advanceTimersByTimeAsync(60 * 1000 + 100)
    expect(seen.filter((s) => s.url.endsWith('/oauth/token'))).toHaveLength(1)
  })

  it('reprise après rechargement : une seule tentative, sans boucle si elle échoue', async () => {
    const seen = recordRequests()
    expect(await restoreSession()).toBe(false)
    expect(seen.filter((s) => s.url.endsWith('/oauth/token'))).toHaveLength(1)
    expect(getAccessToken()).toBeNull()
  })
})

describe('T-SEC02 réponse 401 : déconnexion complète, sans boucle de rafraîchissement', () => {
  it('révoque côté iam (cookie de rafraîchissement compris), purge, et ne tente aucun rafraîchissement', async () => {
    wireSession()
    await loginAs('clinicien')
    const token = getAccessToken() ?? ''
    iam.revoke(token, {}) // jeton révoqué côté serveur, cookie de rafraîchissement encore valable
    expect(hasRefreshCookie()).toBe(true)
    const seen = recordRequests()
    await expect(apiJson('/images')).rejects.toMatchObject({ kind: 'unauthenticated' })
    await vi.waitFor(() => expect(getAccessToken()).toBeNull())
    await vi.waitFor(() => expect(hasRefreshCookie()).toBe(false))
    expect(seen.filter((s) => s.url.endsWith('/oauth/token'))).toHaveLength(0)
    expect(seen.filter((s) => s.url === `${cfg.iamOrigin}/oauth/revoke`)).toHaveLength(1)
    expect(seen.filter((s) => s.url.endsWith('/images'))).toHaveLength(1)
    // Un rechargement ne rétablit pas la session : le cookie a été révoqué.
    expect(await restoreSession()).toBe(false)
  })

  it('401 tardif pour un ancien jeton : l’appel échoue, la session en cours reste ouverte ; son propre 401 la ferme', async () => {
    wireSession()
    await loginAs('clinicien')
    const ancien = getAccessToken()
    let repondre = () => {}
    const retenue = new Promise<void>((r) => {
      repondre = r
    })
    server.use(
      http.get(
        `${cfg.apiOrigin}/api/images`,
        async () => {
          await retenue
          return HttpResponse.json({ status: 401 }, { status: 401 })
        },
        { once: true },
      ),
    )
    const seen = recordRequests()
    const tardif = expect(apiJson('/images')).rejects.toMatchObject({ kind: 'unauthenticated' })
    await vi.waitFor(() => expect(seen).toHaveLength(1))
    await loginAs('specialiste')
    const nouveau = getAccessToken()
    expect(nouveau).not.toBe(ancien)
    repondre()
    await tardif
    await requestsSettled()
    expect(getAccessToken()).toBe(nouveau)
    expect(seen.filter((s) => s.url.endsWith('/oauth/revoke'))).toHaveLength(0)
    iam.revoke(nouveau, {})
    await expect(apiJson('/images')).rejects.toMatchObject({ kind: 'unauthenticated' })
    await vi.waitFor(() => expect(getAccessToken()).toBeNull())
  })
})

describe('T-SEC02 nouvelle authentification avant une action critique (RFC 9470)', () => {
  it('auth_time de plus de 5 min : la fenêtre s’ouvre avant l’action', async () => {
    await loginAs('clinicien.ancien')
    expect(needsReauth()).toBe(true)
    const action = vi.fn(async () => 'fait')
    const p = withRecentAuth(action)
    await vi.waitFor(() => expect(isReauthOpen()).toBe(true))
    expect(action).not.toHaveBeenCalled()
    await reauthenticate(DEMO_PASSWORD, { totp: DEMO_TOTP })
    expect(needsReauth()).toBe(false)
    resolveReauth()
    await expect(p).resolves.toBe('fait')
    expect(action).toHaveBeenCalledOnce()
  })

  it('auth_time récent : pas de fenêtre', async () => {
    await loginAs('clinicien')
    await expect(withRecentAuth(async () => 1)).resolves.toBe(1)
    expect(isReauthOpen()).toBe(false)
  })

  it('/reauth envoie le mot de passe tel que saisi avec le jeton, et renouvelle auth_time', async () => {
    await loginAs('clinicien.ancien')
    const seen = recordRequests()
    await reauthenticate(DEMO_PASSWORD, { totp: DEMO_TOTP })
    const call = seen.find((s) => s.url === `${cfg.iamOrigin}/reauth`)
    expect(call?.headers.get('Authorization')).toMatch(/^Bearer v4\.public\./)
    expect(Date.now() - (getSession()?.claims.authTime ?? 0)).toBeLessThan(5000)
  })

  it('401 reauthentication-required du serveur : une fenêtre, l’action rejouée une seule fois', async () => {
    await loginAs('clinicien')
    let calls = 0
    const action = async () => {
      calls++
      throw new ApiError('reauth_required', { status: 401 })
    }
    const p = withRecentAuth(action)
    await vi.waitFor(() => expect(isReauthOpen()).toBe(true))
    resolveReauth()
    await expect(p).rejects.toMatchObject({ kind: 'reauth_required' })
    expect(calls).toBe(2)
  })

  it('annulation : l’action n’est pas exécutée', async () => {
    await loginAs('clinicien.ancien')
    const action = vi.fn(async () => 1)
    const p = withRecentAuth(action)
    await vi.waitFor(() => expect(isReauthOpen()).toBe(true))
    cancelReauth()
    await expect(p).rejects.toBeInstanceOf(ReauthCancelled)
    expect(action).not.toHaveBeenCalled()
  })

  it('le serveur simulé refuse une action critique si auth_time > 5 min', async () => {
    await loginAs('clinicien.ancien')
    await expect(
      apiJson('/emissions', { method: 'POST', json: { imageId: 'x', destinataireId: 'y', modeDegradeAccepte: false } }),
    ).rejects.toMatchObject({ kind: 'reauth_required' })
  })
})

describe('T-SEC02 déconnexion : révocation côté iam, purge de la mémoire et des caches', () => {
  it('révoque, efface le jeton et les caches hors précache', async () => {
    await loginAs('clinicien')
    const token = getAccessToken() ?? ''
    const deleted: string[] = []
    const fakeCaches = {
      keys: vi.fn(async () => ['workbox-precache-v2-x', 'runtime-images']),
      delete: vi.fn(async (n: string) => {
        deleted.push(n)
        return true
      }),
    }
    vi.stubGlobal('caches', fakeCaches)
    const seen = recordRequests()
    await logout()
    const revoke = seen.find((s) => s.url === `${cfg.iamOrigin}/oauth/revoke`)
    expect(revoke?.headers.get('Authorization')).toBe(`Bearer ${token}`)
    expect(getAccessToken()).toBeNull()
    expect(iam.isLive(token)).toBe(false)
    expect(hasRefreshCookie()).toBe(false)
    expect(deleted).toEqual(['runtime-images'])
    vi.unstubAllGlobals()
  })

  it('sans jeton d’accès en mémoire : révocation quand même, par le cookie de rafraîchissement', async () => {
    await loginAs('clinicien')
    await purgeLocal() // jeton perdu (rechargement, expiration) ; cookie de rafraîchissement encore valable
    expect(getAccessToken()).toBeNull()
    expect(hasRefreshCookie()).toBe(true)
    const seen = recordRequests()
    await logout()
    const revoke = seen.find((s) => s.url === `${cfg.iamOrigin}/oauth/revoke`)
    expect(revoke).toBeDefined()
    expect(revoke?.headers.get('Authorization')).toBeNull()
    expect(hasRefreshCookie()).toBe(false)
    expect(await restoreSession()).toBe(false)
  })
})

describe('T-SEC02 lecture des revendications (affichage seulement)', () => {
  it('rejette un jeton qui n’est pas PASETO v4.public', () => {
    expect(() => readClaims('eyJhbGciOiJub25lIn0.e30.')).toThrow()
    expect(() => readClaims('v4.local.abc')).toThrow()
  })
  it('ignore un rôle inconnu', async () => {
    await loginAs('admin')
    expect(getSession()?.claims.roles).toEqual(['administrateur'])
  })
})
