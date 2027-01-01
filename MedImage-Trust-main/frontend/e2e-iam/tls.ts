import { createHash, X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { connect } from 'node:tls'

/**
 * Confiance TLS du banc : le certificat public de dev, généré à chaque lancement (prepare_tls dev), et lui seul.
 * run.sh le copie hors du dépôt et donne son chemin dans NODE_EXTRA_CA_CERTS. La validation n'est jamais désactivée.
 *
 * - Node (appels directs) lit NODE_EXTRA_CA_CERTS : chaîne, dates et nom vérifiés à chaque connexion.
 * - Chromium et Edge n'ont pas d'option pour une autorité propre à un lancement, et l'installer changerait le magasin du
 *   poste. Ils reçoivent l'empreinte de la clé publique de ce certificat : toute autre clé reste refusée. Pour cette clé,
 *   ils ne contrôlent ni le nom ni les dates ; verifyServer le fait avant le premier scénario.
 */
const file = process.env.NODE_EXTRA_CA_CERTS
if (!file) throw new Error('NODE_EXTRA_CA_CERTS absent : lancer scripts/ci/e2e-iam/run.sh')
const authority = new X509Certificate(readFileSync(file))

const pin = (certificate: X509Certificate): string =>
  createHash('sha256').update(certificate.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')

/** Option de lancement du navigateur : confiance à cette clé publique seulement. */
export const BROWSER_TRUST = `--ignore-certificate-errors-spki-list=${pin(authority)}`

export const HOSTS = ['www', 'api', 'iam'].map((h) => `${h}.medimage.localhost`)

/** Connexion TLS validée (chaîne, dates, nom), sur la même clé que le navigateur ; sinon, erreur. */
export function verifyServer(host: string, port = 443): Promise<void> {
  return new Promise((resolve, reject) => {
    const socket = connect({ host: '127.0.0.1', port, servername: host, timeout: 10_000 }, () => {
      const peer = socket.getPeerX509Certificate()
      socket.destroy()
      if (peer && pin(peer) === pin(authority)) resolve()
      else reject(new Error(`${host} : autre clé que celle du certificat de dev`))
    })
    socket.on('timeout', () => socket.destroy(new Error(`${host} : délai dépassé`)))
    socket.on('error', reject)
  })
}

/** Avant tout scénario (globalSetup) : les trois sites présentent bien le certificat attendu. */
export default async function verifyServers(): Promise<void> {
  for (const host of HOSTS) await verifyServer(host)
}
