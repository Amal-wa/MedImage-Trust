import { describe, expect, it } from 'vitest'
import { BASES, ecartsDocument, lireContrat, Observateur, operationsDuContrat, type Document, type Hote, type Recue } from '../../e2e-iam/contrat'

type Op = { parameters: { name: string; in: string }[]; requestBody?: { content: Record<string, unknown> }; responses: Record<string, { content?: Record<string, unknown> }> }
type Docs = Record<Hote, Document & { paths: Record<string, Record<string, Op>> }>

/** Documents tels que WildFly les déduit du code : chemin de base de l'api, aucun code d'erreur, réponse sans schéma utile. */
function serveur(): Docs {
  const contrat = lireContrat()
  const docs: Docs = { api: { paths: {} }, iam: { paths: {} } }
  const ajouter = (hote: Hote, methode: string, chemin: string, op: Op) => {
    const complet = (hote === 'api' ? '/api' : '') + chemin
    docs[hote].paths[complet] = { ...docs[hote].paths[complet], [methode]: op }
  }
  for (const o of operationsDuContrat(contrat)) {
    const succes = Object.entries(o.operation.responses ?? {}).find(([code]) => code.startsWith('2'))
    ajouter(o.hote, o.methode, o.chemin, {
      parameters: o.parametres.map(({ name, in: ou }) => ({ name, in: ou })),
      ...(o.operation.requestBody ? { requestBody: { content: structuredClone(o.operation.requestBody.content ?? {}) } } : {}),
      responses: { 200: { content: Object.fromEntries(Object.keys(succes?.[1].content ?? {}).map((m) => [m, {}])) } },
    })
  }
  for (const { operation } of contrat['x-hors-contrat'] ?? []) {
    const [hote, methode, chemin] = operation.split(' ') as [Hote, string, string]
    ajouter(hote, methode.toLowerCase(), chemin, { parameters: [], responses: { 200: { content: { 'application/json': {} } } } })
  }
  return docs
}

describe('Contrat de la PWA et document OpenAPI de WildFly', () => {
  it('identiques : aucun écart', () => {
    expect(ecartsDocument(lireContrat(), serveur())).toEqual([])
  })

  const cas: [string, (d: Docs) => void, string][] = [
    ['opération retirée du serveur', (d) => delete d.api.paths['/api/images']!.post, 'api POST /images : au contrat, absente du serveur'],
    ['opération ajoutée au serveur', (d) => { d.api.paths['/api/images']!.delete = d.api.paths['/api/images']!.get! }, 'api DELETE /images : servie, absente du contrat'],
    ['opération passée sur l’autre hôte', (d) => { d.api.paths['/api/activation/fin'] = d.iam.paths['/activation/fin']! }, 'api POST /activation/fin : servie, absente du contrat'],
    ['paramètre de chemin renommé', (d) => { d.api.paths['/api/images/{id}'] = d.api.paths['/api/images/{imageId}']!; delete d.api.paths['/api/images/{imageId}'] },
      'api GET /images/{imageId} : au contrat, absente du serveur'],
    ['paramètre de requête renommé', (d) => { d.api.paths['/api/images']!.get!.parameters[0]!.name = 'page' }, 'api GET /images : paramètres'],
    ['paramètre ajouté', (d) => { d.api.paths['/api/cles']!.get!.parameters.push({ name: 'tous', in: 'query' }) }, 'api GET /cles : paramètres'],
    ['type du corps changé', (d) => { d.api.paths['/api/images']!.post!.requestBody = { content: { '*/*': {} } } }, 'api POST /images : type du corps envoyé'],
    ['type de la réponse changé', (d) => { d.api.paths['/api/images/{imageId}/apercu']!.get!.responses = { 200: { content: { 'image/jpeg': {} } } } },
      'api GET /images/{imageId}/apercu : type de la réponse'],
    ['opération hors contrat disparue', (d) => delete d.iam.paths['/logout'], 'iam POST /logout : déclarée hors contrat, absente du serveur'],
  ]
  it.each(cas)('%s : écart signalé', (_nom, modifier, attendu) => {
    const docs = serveur()
    modifier(docs)
    expect(ecartsDocument(lireContrat(), docs).join('\n')).toContain(attendu)
  })
})

describe('Contrat de la PWA et réponses reçues', () => {
  const probleme = (status: number, plus: object = {}) => JSON.stringify({ type: 'about:blank', title: 'Refus', status, correlationId: 'c-1', ...plus })
  const recue = (r: Partial<Recue>): Recue => ({
    methode: 'GET', url: `${BASES.api}/images?taille=20`, status: 200, type: 'application/json;charset=UTF-8', corps: '{"images":[]}', ...r,
  })
  const ecarts = (r: Partial<Recue>) => new Observateur(lireContrat()).ecarts(recue(r))

  it('réponse conforme : aucun écart, opération retenue', () => {
    const o = new Observateur(lireContrat())
    expect(o.jamaisReussies()).toContain('api GET /images')
    expect(o.ecarts(recue({ status: 401, type: 'application/problem+json', corps: probleme(401) }))).toEqual([])
    expect(o.jamaisReussies(), 'un refus ne compte pas').toContain('api GET /images')
    expect(o.ecarts(recue({}))).toEqual([])
    expect(o.jamaisReussies()).not.toContain('api GET /images')
  })
  it('réponse binaire retenue ; JSON dont le corps n’a pas pu être lu : non retenu', () => {
    const o = new Observateur(lireContrat())
    const apercu = `${BASES.api}/images/00000000-0000-4000-8000-000000000001/apercu`
    expect(o.ecarts(recue({ url: apercu, type: 'image/png', corps: undefined }))).toEqual([])
    expect(o.jamaisReussies()).not.toContain('api GET /images/{imageId}/apercu')
    expect(o.ecarts(recue({ corps: undefined }))).toEqual([])
    expect(o.jamaisReussies()).toContain('api GET /images')
  })
  it('code, type, propriété en trop, manquante ou d’un autre type : écart, sans la valeur reçue', () => {
    expect(ecarts({ status: 418 })).toEqual(['api GET /images 418 : code absent du contrat'])
    expect(ecarts({ type: 'text/html', corps: undefined })).toEqual(['api GET /images 200 : type text/html, contrat [application/json]'])
    expect(ecarts({ type: undefined, corps: '' })).toEqual(['api GET /images 200 : type absent, contrat [application/json]'])
    expect(ecarts({ corps: '{"images":[],"secret":"valeur"}' })).toEqual(['api GET /images 200 : corps / additionalProperties secret'])
    expect(ecarts({ corps: '{}' })).toEqual(['api GET /images 200 : corps / required images'])
    expect(ecarts({ corps: '{"images":"valeur"}' })).toEqual(['api GET /images 200 : corps /images type'])
    expect(ecarts({ corps: '{' })).toEqual(['api GET /images 200 : JSON illisible'])
    expect(ecarts({ status: 404, type: 'application/problem+json', corps: probleme(404, { trace: 'x' }) }))
      .toEqual(['api GET /images 404 : corps / additionalProperties trace'])
  })
  it('adresse hors du contrat : refus 404 et opérations déclarées seulement', () => {
    expect(ecarts({ url: `${BASES.api}/inconnue`, status: 404 })).toEqual([])
    expect(ecarts({ url: `${BASES.api}/inconnue` })).toEqual(['api GET : 200 hors du contrat'])
    expect(ecarts({ url: `${BASES.iam}/oauth/token`, methode: 'POST' })).toEqual([])
    expect(ecarts({ methode: 'OPTIONS', status: 200 })).toEqual([])
  })
  it('hôte exact : une origine qui commence pareil n’est pas observée', () => {
    expect(Observateur.concerne(`${BASES.iam}/oauth/token`)).toBe(true)
    expect(Observateur.concerne(`${BASES.iam}.autre.example/`)).toBe(false)
    expect(Observateur.concerne('https://www.medimage.localhost/')).toBe(false)
  })
})
