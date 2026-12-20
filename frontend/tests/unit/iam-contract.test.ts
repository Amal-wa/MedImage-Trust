import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { DEMO_PASSWORD, DEMO_RECOVERY, DEMO_TOTP, MOCK_USERS, MockIam, TENANTS } from '../../src/mocks/iamCore'

/**
 * Contrat de POST /oauth/authorize (frontend/contract/iam-authorize.json), joué contre l'iam simulé. Le même fichier
 * est joué contre le vrai iam par IamAuthorizeContractTest (middleware/iam) : si le mock s'écarte d'iam (nom de
 * champ, format, compte en attente), l'un des deux tests échoue.
 */
interface ContractCase {
  name: string
  account: 'confirmed' | 'pending'
  set: Record<string, string | null>
  expect: 'code' | 'access_denied' | 'invalid_request' | 'rejected'
}

interface Contract {
  base: Record<string, string>
  cases: ContractCase[]
}

const contract = JSON.parse(readFileSync(join(process.cwd(), 'contract/iam-authorize.json'), 'utf8')) as Contract

function values(login: string): Record<string, string> {
  const user = MOCK_USERS[login]!
  return {
    CLIENT_ID: 'medimage-pwa',
    REDIRECT_URI: 'https://www.medimage.localhost/connexion/retour',
    STATE: 'etat-contrat-0123456789',
    CHALLENGE: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    TENANT: user.tenant,
    TENANT_UPPER: user.tenant.toUpperCase(),
    TENANT_OTHER: user.tenant === TENANTS.H2 ? TENANTS.H1 : TENANTS.H2,
    LOGIN: login,
    LOGIN_UPPER: login.toUpperCase(),
    PASSWORD: DEMO_PASSWORD,
    PASSWORD_WRONG: `${DEMO_PASSWORD}-faux`, // dérivé pendant le test : aucun mot de passe écrit en dur
    TOTP: DEMO_TOTP,
    TOTP_WRONG: '654321', // différent de DEMO_TOTP (123456)
    RECOVERY: DEMO_RECOVERY,
    RECOVERY_SPACED: DEMO_RECOVERY.replace('-', ' ').toLowerCase(),
  }
}

function fill(text: string, v: Record<string, string>): string {
  return text.replace(/\$\{([A-Z_]+)\}/g, (_, k: string) => {
    const value = v[k]
    if (value === undefined) throw new Error(`remplacement inconnu : ${k}`)
    return value
  })
}

function outcome(r: { status: number; location?: string }): string {
  if (r.status === 400 && !r.location) return 'rejected'
  const back = new URL(r.location ?? 'https://x.invalid/')
  return back.searchParams.has('code') ? 'code' : (back.searchParams.get('error') ?? `statut ${r.status}`)
}

describe('Contrat /oauth/authorize : l’iam simulé accepte et refuse comme iam', () => {
  it('le fichier de contrat couvre les résultats et les deux états de compte', () => {
    expect(new Set(contract.cases.map((c) => c.expect))).toEqual(
      new Set(['code', 'access_denied', 'invalid_request', 'rejected']),
    )
    expect(new Set(contract.cases.map((c) => c.account))).toEqual(new Set(['confirmed', 'pending']))
  })

  for (const c of contract.cases) {
    it(c.name, () => {
      const iam = new MockIam(Date.now, ['https://www.medimage.localhost/connexion/retour'])
      const login = c.account === 'pending' ? 'nouveau' : 'clinicien'
      expect(MOCK_USERS[login]!.pending ?? false).toBe(c.account === 'pending')
      const v = values(login)
      const fields: Record<string, string | null> = { ...contract.base, ...c.set }
      const form = new URLSearchParams()
      for (const [k, value] of Object.entries(fields)) if (value !== null) form.append(k, fill(value, v))
      expect(outcome(iam.authorize(form))).toBe(c.expect)
    })
  }
})
