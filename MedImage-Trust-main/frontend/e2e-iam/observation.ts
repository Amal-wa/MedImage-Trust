import { expect, test as base, type BrowserContext, type Response } from '@playwright/test'
import { lireContrat, Observateur, type Recue } from './contrat'

export { expect }

/** Partagé par tous les scénarios (un seul processus) : zz-contrat-iam.spec.ts lit le bilan à la fin. */
export const observateur = new Observateur(lireContrat())
const ecarts = new Set<string>()

export function noter(recue: Recue): void {
  for (const e of observateur.ecarts(recue)) ecarts.add(e)
}

/** Scénarios du banc : toute réponse d'api ou d'iam, dans n'importe quelle page, est comparée au contrat de la PWA. */
export const test = base.extend<{ contrat: void }>({
  contrat: [
    async ({ browser }, use) => {
      const lectures: Promise<void>[] = []
      const suivre = (r: Response) => {
        // Une lecture qui passe par le service worker est vue deux fois : ici sans son corps, puis entière côté page.
        if (!Observateur.concerne(r.url()) || r.request().serviceWorker()) return
        const type = r.headers()['content-type']
        const lire = async () => {
          // Le corps d'une page déjà quittée n'est plus lisible : code et type restent contrôlés.
          const corps = type?.includes('json') ? await r.text().catch(() => undefined) : type === undefined ? '' : undefined
          noter({ methode: r.request().method(), url: r.url(), status: r.status(), type, corps })
        }
        lectures.push(lire())
      }
      const brancher = (c: BrowserContext) => c.on('response', suivre)
      browser.contexts().forEach(brancher)
      browser.on('context', brancher)
      await use()
      browser.off('context', brancher)
      await Promise.all(lectures)
      const trouves = [...ecarts]
      ecarts.clear()
      expect(trouves, 'réponses du serveur différentes du contrat de la PWA').toEqual([])
    },
    { auto: true },
  ],
})
