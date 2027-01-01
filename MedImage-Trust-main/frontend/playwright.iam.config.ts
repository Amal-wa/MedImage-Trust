import { defineConfig, devices } from '@playwright/test'
import { BROWSER_TRUST } from './e2e-iam/tls'

/**
 * e2e contre le vrai iam (banc scripts/ci/e2e-iam : WildFly 42, iam, api, PostgreSQL 18, PWA de production servie par
 * WildFly sur https://www.medimage.localhost). Comptes de test créés par CreateAccount pendant le lancement, lus dans
 * E2E_IAM_SECRETS (hors du dépôt). Lancement : scripts/ci/e2e-iam/run.sh all.
 */
export default defineConfig({
  testDir: 'e2e-iam',
  // Nom, dates et autorité du certificat vérifiés avant le premier scénario.
  globalSetup: './e2e-iam/tls.ts',
  fullyParallel: false,
  workers: 1,
  // Pas de nouvel essai : les codes TOTP et de secours sont à usage unique, un second passage fausserait les scénarios.
  retries: 0,
  // JUnit : jamais publié tel quel ; réduit aux noms et aux résultats (scripts/ci/traceability.py collect).
  reporter: process.env.CI
    ? [
        ['list'],
        ['html', { open: 'never', outputFolder: 'playwright-report-iam' }],
        ['junit', { outputFile: 'test-results-junit/playwright-iam.xml' }],
      ]
    : 'list',
  timeout: 60_000,
  use: {
    ...devices['Desktop Chrome'],
    ...(process.env.PW_CHANNEL ? { channel: process.env.PW_CHANNEL } : {}),
    baseURL: 'https://www.medimage.localhost',
    // Validation TLS active : confiance au seul certificat de dev du banc (e2e-iam/tls.ts).
    launchOptions: { args: [BROWSER_TRUST] },
    locale: 'fr-FR',
    // Ni trace ni capture : elles garderaient les mots de passe et codes saisis (comptes jetables, mais rien dans les
    // journaux ni les artefacts de CI).
    trace: 'off',
    screenshot: 'off',
    video: 'off',
  },
  projects: [{ name: 'iam réel' }],
})
