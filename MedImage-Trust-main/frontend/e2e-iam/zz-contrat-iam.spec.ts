import { request } from 'node:https'
import { ecartsDocument, lireContrat, type Document, type Hote } from './contrat'
import { expect, observateur, test } from './observation'

/** Document OpenAPI que WildFly déduit de l'application déployée ; servi par le banc seulement (wildfly.sh publish). */
function document(hote: Hote): Promise<Document> {
  const host = `${hote}.medimage.localhost`
  return new Promise((resolve, reject) => {
    request({ host: '127.0.0.1', port: 443, servername: host, path: '/openapi?format=JSON', headers: { Host: host, Accept: 'application/json' } }, (r) => {
      const parts: Buffer[] = []
      r.on('data', (d: Buffer) => parts.push(d))
      r.on('error', reject)
      r.on('end', () => {
        if (r.statusCode !== 200) reject(new Error(`${host}/openapi : ${r.statusCode}`))
        else resolve(JSON.parse(Buffer.concat(parts).toString('utf8')) as Document)
      })
    }).on('error', reject).end()
  })
}

// Dernier fichier de la suite (ordre alphabétique, un seul processus) : le second test fait le bilan de tous les scénarios.
test.describe('Contrat de la PWA et serveur réel', () => {
  test('chemins, méthodes, paramètres et types : contrat identique au document produit par WildFly', async () => {
    expect(ecartsDocument(lireContrat(), { api: await document('api'), iam: await document('iam') })).toEqual([])
  })

  test('chaque opération du contrat a réussi au moins une fois, corps conforme au schéma', () => {
    expect(observateur.jamaisReussies()).toEqual([])
  })
})
