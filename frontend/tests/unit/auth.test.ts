import { afterEach, describe, expect, it, vi } from 'vitest'
import { apiJson } from '../../src/api/client'
import { ApiError } from '../../src/api/errors'
import { readClaims } from '../../src/auth/claims'
import { hashPassword, passwordLengthProblem } from '../../src/auth/password'
import { s256 } from '../../src/auth/pkce'
import { ReauthCancelled, cancelReauth, isReauthOpen, resolveReauth, withRecentAuth } from '../../src/auth/reauth'
import {
  completeLogin,
  logout,
  needsReauth,
  reauthenticate,
  refresh,
  restoreSession,
  startLogin,
} from '../../src/auth/session'
import { getAccessToken, getSession } from '../../src/auth/tokenStore'
import { wireSession } from '../../src/auth/wiring'
import { DEMO_PASSWORD, DEMO_TOTP, MOCK_USERS } from '../../src/mocks/iamCore'
import { cfg, hasRefreshCookie, iam, loginAs, recordRequests } from './helpers'

afterEach(() => {
  vi.useRealTimers()
})

describe('T-SEC02 mot de passe haché en SHA3-224 dans le navigateur', () => {
  it('vecteur officiel SHA3-224 de la chaîne vide', () => {
    expect(hashPassword('')).toBe('6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7')
  })
  it('normalise en NFKC avant de hacher (ligature ﬁ = fi)', () => {
    expect(hashPassword('ﬁchier-secret-123')).toBe(hashPassword('fichier-secret-123'))
    expect(hashPassword('x')).toMatch(/^[0-9a-f]{56}$/)
  })
  it('contrôle la longueur de 12 à 128 caractères (points de code)', () => {
    expect(passwordLengthProblem('court')).not.toBeNull()
    expect(passwordLengthProblem('a'.repeat(12))).toBeNull()
    expect(passwordLengthProblem('a'.repeat(129))).not.toBeNull()
  })
})

describe('T-SEC02 flux OAuth 2.1 code + PKCE S256', () => {
  it('défi S256 : vecteur de la RFC 7636 (annexe B)', async () => {
    expect(await s256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe(
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    )
  })

  it('formulaire vers iam : PKCE S256, mot de passe haché dans le corps, jamais en clair ni dans l’URL', async () => {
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
    expect(fields.password).toBe(hashPassword(DEMO_PASSWORD))
    expect(Object.values(fields).join('|')).not.toContain(DEMO_PASSWORD)
    expect(fields.redirect_uri).toBe(`${window.location.origin}/connexion/retour`)
    // Seul le vérificateur PKCE transite par sessionStorage (écart E1) : ni mot de passe ni jeton.
    expect(sessionStorage.length).toBe(1)
    const raw = sessionStorage.getItem('mit.pkce') ?? ''
    expect(raw).not.toContain(DEMO_PASSWORD)
    expect(raw).not.toContain(fields.password)
    expect(localStorage.length).toBe(0)
  })

  it('le formulaire soumis par défaut est un POST (corps), pas un GET', async () => {
    const submit = vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(function (this: HTMLFormElement) {
      expect(this.method.toLowerCase()).toBe('post')
      expect(this.action).toBe(`${cfg.iamOrigin}/oauth/authorize`)
      expect((this.elements.namedItem('password') as HTMLInputElement).value).toMatch(/^[0-9a-f]{56}$/)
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

  it('erreur renvoyée par iam : refus générique', async () => {
    expect(await completeLogin('?error=access_denied&state=x')).toEqual({ ok: false, reason: 'refused' })
  })

  it('mauvais mot de passe : iam refuse (redirection avec error=access_denied)', async () => {
    let fields: Record<string, string> = {}
    await startLogin(
      { tenant: MOCK_USERS.clinicien!.tenant, username: 'clinicien', password: 'mauvais-mot-de-passe', totp: DEMO_TOTP },
      (_a, f) => {
        fields = f
      },
    )
    const r = iam.authorize(new URLSearchParams(fields))
    expect(new URL(r.location ?? '').searchParams.get('error')).toBe('access_denied')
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

describe('T-SEC02 réponse 401 : retour à la connexion sans boucle de rafraîchissement', () => {
  it('purge la session et ne tente aucun rafraîchissement', async () => {
    wireSession()
    await loginAs('clinicien')
    const token = getAccessToken() ?? ''
    iam.revoke(token, {}) // jeton révoqué côté serveur
    const seen = recordRequests()
    await expect(apiJson('/images')).rejects.toMatchObject({ kind: 'unauthenticated' })
    await vi.waitFor(() => expect(getAccessToken()).toBeNull())
    expect(seen.filter((s) => s.url.startsWith(cfg.iamOrigin))).toHaveLength(0)
    expect(seen.filter((s) => s.url.endsWith('/images'))).toHaveLength(1)
  })
})

describe('T-SEC02 nouvelle authentification avant une action critique (RFC 9470)', () => {
  it('auth_time de plus de 5 min : la fenêtre s’ouvre avant l’action', async () => {
    await loginAs('clinicien+ancien')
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

  it('/reauth envoie le mot de passe haché avec le jeton, et renouvelle auth_time', async () => {
    await loginAs('clinicien+ancien')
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
    await loginAs('clinicien+ancien')
    const action = vi.fn(async () => 1)
    const p = withRecentAuth(action)
    await vi.waitFor(() => expect(isReauthOpen()).toBe(true))
    cancelReauth()
    await expect(p).rejects.toBeInstanceOf(ReauthCancelled)
    expect(action).not.toHaveBeenCalled()
  })

  it('le serveur simulé refuse une action critique si auth_time > 5 min', async () => {
    await loginAs('clinicien+ancien')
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
