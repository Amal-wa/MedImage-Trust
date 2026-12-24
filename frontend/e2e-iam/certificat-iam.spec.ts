import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test } from './observation'
import { direct } from './api'
import { HOSTS, verifyServer } from './tls'

/** Le banc valide le certificat du serveur : un certificat qui ne correspond pas fait échouer les appels et les pages. */
test.describe('Certificat du serveur', () => {
  let server: Server
  let port: number

  /** Serveur local avec un certificat de même nom et de même forme que celui de dev, mais d'une autre clé. */
  test.beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), 'mit-tls-'))
    try {
      const key = join(dir, 'autre.key')
      const crt = join(dir, 'autre.crt')
      execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
        '-days', '1', '-subj', '/CN=*.medimage.localhost', '-addext',
        'subjectAltName=DNS:*.medimage.localhost,DNS:medimage.localhost', '-keyout', key, '-out', crt], { stdio: 'ignore' })
      server = createServer({ key: readFileSync(key), cert: readFileSync(crt) }, (_, res) => res.end('jamais lu'))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
    await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready))
    port = (server.address() as AddressInfo).port
  })

  test.afterAll(() => {
    server?.closeAllConnections()
    server?.close()
  })

  test('certificat de dev : accepté par Node et par le navigateur', async ({ page }) => {
    for (const host of HOSTS) await verifyServer(host)
    expect((await direct('GET', '/images', {})).status).toBe(401)
    expect((await direct('GET', '/health', {})).status).toBe(200)
    expect((await page.goto('/'))?.status()).toBe(200)
  })

  test('autre certificat pour le même nom : refusé par Node et par le navigateur', async ({ page }) => {
    await expect(direct('GET', '/images', {}, undefined, port)).rejects.toMatchObject({ code: 'DEPTH_ZERO_SELF_SIGNED_CERT' })
    await expect(verifyServer(HOSTS[0]!, port)).rejects.toMatchObject({ code: 'DEPTH_ZERO_SELF_SIGNED_CERT' })
    await expect(page.goto(`https://www.medimage.localhost:${port}/`)).rejects.toThrow(/net::ERR_CERT_(AUTHORITY_)?INVALID/)
  })

  test('certificat de dev présenté pour un autre nom : refusé', async () => {
    await expect(verifyServer('www.autre.localhost')).rejects.toMatchObject({ code: 'ERR_TLS_CERT_ALTNAME_INVALID' })
  })
})
