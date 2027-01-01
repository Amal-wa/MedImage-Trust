import { screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { APP_ROUTES } from '../../src/routes'
import { loginAs, renderAt, type MockUserName } from './helpers'

const NAV: Record<MockUserName, string[]> = {
  clinicien: ['Import', 'Images et RONI', 'Émission clinique', 'Export de recherche', 'Extraction du lien'],
  specialiste: ['Import', 'Images et RONI', 'Boîte de réception', 'Vérification'],
  chercheur: ['Boîte de réception'],
  securite: ['Vérification', 'Analyse de copie', 'Alertes', 'Journal', 'Clés'],
  admin: ['Administration'],
}

async function navLinks(): Promise<string[]> {
  const nav = await screen.findByRole('navigation', { name: 'Navigation principale' })
  return within(nav)
    .getAllByRole('link')
    .map((a) => a.textContent ?? '')
    .filter((t) => t !== 'Accueil')
}

describe('T-SEC03 affichage selon le rôle lu dans le jeton (annexe G)', () => {
  for (const [user, expected] of Object.entries(NAV) as [MockUserName, string[]][]) {
    it(`${user} : menu conforme à la matrice`, async () => {
      await loginAs(user)
      renderAt('/')
      expect(await navLinks()).toEqual(expected)
    })
  }

  it('route interdite au rôle : même page qu’une route inexistante', async () => {
    await loginAs('chercheur')
    const forbidden = renderAt('/analyse')
    await screen.findByTestId('introuvable')
    const a = screen.getByTestId('introuvable').outerHTML
    forbidden.unmount()
    renderAt('/route-inexistante')
    await screen.findByTestId('introuvable')
    expect(screen.getByTestId('introuvable').outerHTML).toBe(a)
  })

  it('sans session : retour à l’écran de connexion', async () => {
    renderAt('/images')
    expect(await screen.findByRole('heading', { name: /Connexion/ })).toBeInTheDocument()
  })
})

describe('T-SEC10 l’administrateur n’a accès à aucun écran d’images, de clés ni de journal', () => {
  it('aucune route d’images, de clés, de journal, d’alertes ni d’analyse n’accepte le rôle administrateur', () => {
    const forbidden = /images|import|emission|export|reception|verification|extraction|analyse|alertes|journal|cles/
    for (const r of APP_ROUTES.filter((x) => forbidden.test(x.path))) {
      expect(r.roles, r.path).not.toContain('administrateur')
    }
    expect(APP_ROUTES.filter((r) => r.roles.includes('administrateur')).map((r) => r.path)).toEqual(['/administration'])
  })
  for (const path of ['/images', '/import', '/cles', '/journal', '/alertes', '/reception/40000000-0000-4000-8000-000000000001']) {
    it(`administrateur sur ${path} : page introuvable`, async () => {
      await loginAs('admin')
      renderAt(path)
      expect(await screen.findByTestId('introuvable')).toBeInTheDocument()
    })
  }
})

describe('T-SEC-K05 registre des clés réservé au responsable sécurité', () => {
  it('seul le rôle responsable sécurité voit l’écran des clés', () => {
    expect(APP_ROUTES.find((r) => r.path === '/cles')?.roles).toEqual(['responsable_securite'])
  })
})
