import { defineConfig, devices } from '@playwright/test'

/**
 * NF02 matrice navigateurs × appareils, seulement avec PW_MATRIX=1 : sans cette variable, la CI lancerait des navigateurs
 * qu'elle n'installe pas (npx playwright install firefox webkit). Build mock, matrice-navigateurs.spec.ts seul.
 * channel: undefined : PW_CHANNEL (chrome, msedge) ne vaut que pour Chromium.
 */
const MATRICE = /matrice-navigateurs/
function projetMatrice(name: string, device: string) {
  const d = devices[device]
  // Un nom inconnu donnerait le navigateur par défaut (Chromium) sans le dire.
  if (!d) throw new Error(`Appareil Playwright inconnu : ${device}`)
  return { name, testMatch: MATRICE, use: { ...d, baseURL: 'http://localhost:4174', channel: undefined } }
}
const matrice = process.env.PW_MATRIX === '1'
  ? [
      projetMatrice('firefox', 'Desktop Firefox'),
      projetMatrice('webkit', 'Desktop Safari'),
      // Moteur WebKit : équivalent de Safari sur iPad.
      projetMatrice('tablette', 'iPad (gen 7)'),
    ]
  : []

/**
 * e2e contre les mocks (build `--mode mock` servi par `vite preview --mode mock`, port 4174 : API simulée par MSW,
 * iam par le serveur Vite) ; le test du service worker vise le build de production (port 4173, sans mocks).
 * Les deux builds sont produits avant (npm run test:e2e).
 */
export default defineConfig({
  testDir: 'e2e',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  // JUnit : réduit ensuite aux noms et aux résultats pour le contrôle de traçabilité (scripts/ci/traceability.py).
  reporter: process.env.CI
    ? [['list'], ['html', { open: 'never' }], ['junit', { outputFile: 'test-results-junit/playwright.xml' }]]
    : 'list',
  timeout: 60_000,
  // PW_CHANNEL (facultatif) : navigateur installé sur le poste (chrome, msedge) au lieu du Chromium de Playwright.
  use: {
    ...devices['Desktop Chrome'],
    ...(process.env.PW_CHANNEL ? { channel: process.env.PW_CHANNEL } : {}),
    locale: 'fr-FR',
    trace: 'retain-on-failure',
  },
  projects: [
    { name: 'mock', testIgnore: /service-worker/, use: { baseURL: 'http://localhost:4174' } },
    // Build de production : service worker, Trusted Types, établissements (sans mocks).
    { name: 'production', testMatch: /service-worker/, use: { baseURL: 'http://localhost:4173' } },
    ...matrice,
  ],
  webServer: [
    { command: 'npx vite preview --mode mock', url: 'http://localhost:4174', reuseExistingServer: !process.env.CI },
    { command: 'npx vite preview', url: 'http://localhost:4173', reuseExistingServer: !process.env.CI },
  ],
})
