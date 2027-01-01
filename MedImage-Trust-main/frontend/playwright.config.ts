import { defineConfig, devices } from '@playwright/test'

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
  ],
  webServer: [
    { command: 'npx vite preview --mode mock', url: 'http://localhost:4174', reuseExistingServer: !process.env.CI },
    { command: 'npx vite preview', url: 'http://localhost:4173', reuseExistingServer: !process.env.CI },
  ],
})
