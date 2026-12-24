import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { Ajv2020, type ValidateFunction } from 'ajv/dist/2020.js'
import { parse } from 'yaml'

/**
 * Comparaison du contrat de la PWA (openapi/medimage.yaml) et du serveur réel, en deux temps :
 *  - `ecartsDocument` : document OpenAPI que WildFly déduit du code déployé (chemins, méthodes, paramètres, types de médias) ;
 *  - `Observateur` : chaque réponse reçue pendant les scénarios (code, type de média, corps validé par le schéma du contrat).
 * Le second couvre ce que le premier ne peut pas dire : les ressources rendent du JSON déjà écrit, sans type Java décrit.
 */

type Json = Record<string, unknown>
interface Media { schema?: unknown }
interface Reponse { content?: Record<string, Media> }
interface Parametre { name: string; in: string; schema?: unknown }
interface Operation {
  parameters?: Parametre[]
  requestBody?: { content?: Record<string, Media> }
  responses?: Record<string, Reponse>
}
export interface Document {
  servers?: { url: string }[]
  paths: Record<string, Json>
  components?: Json
  'x-hors-contrat'?: { operation: string; raison: string }[]
}
export type Hote = 'api' | 'iam'

const METHODES = ['get', 'post', 'put', 'patch', 'delete', 'head', 'trace'] as const

/** Origine et chemin de base de chaque hôte du banc. */
export const BASES: Record<Hote, string> = { api: 'https://api.medimage.localhost/api', iam: 'https://iam.medimage.localhost' }

export function lireContrat(): Document {
  return parse(readFileSync(join(process.cwd(), 'openapi/medimage.yaml'), 'utf8')) as Document
}

/** Suit un renvoi interne `#/…` ; un renvoi inconnu est une erreur, jamais ignoré. */
function resoudre<T>(doc: Document, valeur: unknown): T {
  const ref = (valeur as { $ref?: string } | undefined)?.$ref
  if (ref === undefined) return valeur as T
  let v: unknown = doc
  for (const nom of ref.replace(/^#\//, '').split('/')) v = (v as Json | undefined)?.[nom]
  if (v === undefined) throw new Error(`renvoi inconnu : ${ref}`)
  return resoudre<T>(doc, v)
}

interface Op {
  hote: Hote
  methode: string
  /** Chemin sans le chemin de base de l'hôte. */
  chemin: string
  operation: Operation
  parametres: Parametre[]
}

const nom = (o: { hote: Hote; methode: string; chemin: string }) => `${o.hote} ${o.methode.toUpperCase()} ${o.chemin}`

function operations(doc: Document, hoteDe: (chemin: Json) => Hote, retirer = ''): Op[] {
  return Object.entries(doc.paths).flatMap(([chemin, brut]) => {
    const item = resoudre<Json>(doc, brut)
    return METHODES.filter((m) => item[m] !== undefined).map((methode) => {
      const operation = item[methode] as Operation
      const communs = (item.parameters as unknown[] | undefined) ?? []
      return {
        hote: hoteDe(item), methode, operation,
        chemin: retirer && chemin.startsWith(`${retirer}/`) ? chemin.slice(retirer.length) : chemin,
        parametres: [...communs, ...(operation.parameters ?? [])].map((p) => resoudre<Parametre>(doc, p)),
      }
    })
  })
}

export function operationsDuContrat(doc: Document): Op[] {
  return operations(doc, (item) => {
    const url = (item.servers as { url: string }[] | undefined)?.[0]?.url
    return url?.startsWith('https://iam.') ? 'iam' : 'api'
  })
}

/**
 * En-têtes que la norme OpenAPI exclut des paramètres, et Content-Length, toujours posé par le navigateur : le contrat en parle
 * dans ses descriptions.
 */
const EN_TETES_COURANTS = ['accept', 'content-type', 'authorization', 'content-length']

const listeParametres = (o: Op) =>
  o.parametres.map((p) => `${p.in} ${p.in === 'header' ? p.name.toLowerCase() : p.name}`)
    .filter((p) => !EN_TETES_COURANTS.includes(p.replace(/^header /, ''))).sort()

const listeMedias = (contenu: Record<string, Media> | undefined) => Object.keys(contenu ?? {}).sort()

/** Types de médias des réponses de succès du contrat ; ceux des erreurs sont contrôlés sur les réponses réelles. */
const mediasDeSucces = (doc: Document, o: Op) =>
  [...new Set(Object.entries(o.operation.responses ?? {}).filter(([code]) => code.startsWith('2') || code === 'default')
    .flatMap(([, r]) => listeMedias(resoudre<Reponse>(doc, r).content)))].sort()

/** Écarts entre le contrat et les documents OpenAPI produits par WildFly pour les deux hôtes. Vide : identiques. */
export function ecartsDocument(contrat: Document, reels: Record<Hote, Document>): string[] {
  const ecarts: string[] = []
  const prevues = operationsDuContrat(contrat)
  const servies = (['api', 'iam'] as const).flatMap((h) => operations(reels[h], () => h, new URL(BASES[h]).pathname.replace(/\/$/, '')))
  const hors = (contrat['x-hors-contrat'] ?? []).map((h) => h.operation)
  const attendues = new Map(prevues.map((o) => [nom(o), o]))
  const reelles = new Map(servies.map((o) => [nom(o), o]))

  for (const cle of attendues.keys()) if (!reelles.has(cle)) ecarts.push(`${cle} : au contrat, absente du serveur`)
  for (const cle of reelles.keys()) {
    if (!attendues.has(cle) && !hors.includes(cle)) ecarts.push(`${cle} : servie, absente du contrat`)
  }
  for (const cle of hors) {
    if (attendues.has(cle)) ecarts.push(`${cle} : au contrat et déclarée hors contrat`)
    if (!reelles.has(cle)) ecarts.push(`${cle} : déclarée hors contrat, absente du serveur`)
  }
  for (const [cle, prevue] of attendues) {
    const reelle = reelles.get(cle)
    if (!reelle) continue
    const comparer = (quoi: string, a: string[], b: string[]) => {
      if (a.join('\n') !== b.join('\n')) ecarts.push(`${cle} : ${quoi}, contrat [${a.join(', ')}], serveur [${b.join(', ')}]`)
    }
    comparer('paramètres', listeParametres(prevue), listeParametres(reelle))
    comparer('type du corps envoyé', listeMedias(prevue.operation.requestBody?.content), listeMedias(reelle.operation.requestBody?.content))
    comparer('type de la réponse', mediasDeSucces(contrat, prevue), mediasDeSucces(reels[reelle.hote], reelle))
  }
  return ecarts
}

/**
 * Schéma du contrat rendu strict : une propriété que le contrat ne décrit pas est un écart, même si le contrat ne l'interdit pas
 * explicitement. Les renvois `#/components/schemas/x` deviennent `#/$defs/x`.
 */
function strict(schema: unknown): unknown {
  if (Array.isArray(schema)) return schema.map(strict)
  if (typeof schema !== 'object' || schema === null) return schema
  const s = Object.fromEntries(Object.entries(schema).map(([k, v]) => {
    if (k === '$ref') return [k, String(v).replace('#/components/schemas/', '#/$defs/')]
    if (k === 'properties') return [k, Object.fromEntries(Object.entries(v as Json).map(([p, x]) => [p, strict(x)]))]
    return [k, k === 'enum' || k === 'const' || k === 'default' || k === 'example' || k === 'examples' ? v : strict(v)]
  }))
  if (s.properties !== undefined && s.additionalProperties === undefined) s.additionalProperties = false
  return s
}

const DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/

export interface Recue {
  methode: string
  url: string
  status: number
  type: string | undefined
  /** Texte du corps ; `undefined` : illisible après coup (page quittée), alors non validé. */
  corps: string | undefined
}

/** Contrôle chaque réponse reçue des deux hôtes et retient les opérations vues. */
export class Observateur {
  private readonly ajv = new Ajv2020({ allErrors: true, strict: false })
  private readonly ops: Op[]
  private readonly hors: Op[]
  private readonly schemas = new Map<string, ValidateFunction>()
  private readonly defs: unknown
  /** Opération → codes reçus dont le corps a été contrôlé. */
  readonly vues = new Map<string, Set<string>>()

  constructor(private readonly contrat: Document) {
    this.ajv.addFormat('date-time', (v: string) => DATE.test(v) && !Number.isNaN(Date.parse(v)))
    this.ajv.addFormat('uuid', /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/)
    this.ajv.addFormat('binary', true)
    this.ops = operationsDuContrat(contrat)
    this.hors = (contrat['x-hors-contrat'] ?? []).map(({ operation }) => {
      const [hote, methode, chemin] = operation.split(' ') as [Hote, string, string]
      return { hote, methode: methode.toLowerCase(), chemin, operation: {}, parametres: [] }
    })
    this.defs = Object.fromEntries(Object.entries((contrat.components?.schemas ?? {}) as Json).map(([k, v]) => [k, strict(v)]))
  }

  /** Vrai si l'adresse est celle de l'un des deux hôtes. */
  static concerne(url: string): boolean {
    return Object.values(BASES).some((b) => url === b || url.startsWith(`${b}/`))
  }

  /** Écarts de cette réponse avec le contrat ; jamais le corps ni l'adresse complète dans le message. */
  ecarts(r: Recue): string[] {
    const methode = r.methode.toLowerCase()
    if (methode === 'options') return []
    const hote: Hote = r.url.startsWith(BASES.api) ? 'api' : 'iam'
    const chemin = new URL(r.url).pathname.slice(new URL(BASES[hote]).pathname.replace(/\/$/, '').length)
    const op = this.trouver(this.ops, hote, methode, chemin)
    if (!op) {
      // Adresse inconnue du contrat : seul un refus « introuvable » est attendu.
      return this.trouver(this.hors, hote, methode, chemin) || r.status === 404 ? [] : [`${hote} ${r.methode} : ${r.status} hors du contrat`]
    }
    const cle = `${nom(op)} ${r.status}`
    const brute = op.operation.responses?.[String(r.status)]
    if (brute === undefined) return [`${cle} : code absent du contrat`]
    const contenu = resoudre<Reponse>(this.contrat, brute).content
    const type = r.type?.split(';')[0]?.trim().toLowerCase() || undefined
    if (!contenu) return type || r.corps ? [`${cle} : corps ${type ?? ''} non prévu`] : this.vue(op, r.status)
    if (type === undefined || contenu[type] === undefined) return [`${cle} : type ${type ?? 'absent'}, contrat [${listeMedias(contenu).join(', ')}]`]
    if (type.endsWith('json')) {
      if (r.corps === undefined) return []
      let valeur: unknown
      try {
        valeur = JSON.parse(r.corps)
      } catch {
        return [`${cle} : JSON illisible`]
      }
      const valide = this.schema(`${nom(op)} ${r.status} ${type}`, contenu[type].schema)
      if (!valide(valeur)) {
        return (valide.errors ?? []).map((e) => {
          const p = e.params as { additionalProperty?: string; missingProperty?: string }
          return `${cle} : corps ${e.instancePath || '/'} ${e.keyword} ${p.additionalProperty ?? p.missingProperty ?? ''}`.trimEnd()
        })
      }
    }
    return this.vue(op, r.status)
  }

  /** Opérations du contrat dont aucune réponse de succès n'a été contrôlée. */
  jamaisReussies(): string[] {
    return this.ops.map(nom).filter((n) => ![...(this.vues.get(n) ?? [])].some((c) => c.startsWith('2')))
  }

  private vue(op: Op, status: number): string[] {
    const codes = this.vues.get(nom(op)) ?? new Set<string>()
    codes.add(String(status))
    this.vues.set(nom(op), codes)
    return []
  }

  private trouver(ops: Op[], hote: Hote, methode: string, chemin: string): Op | undefined {
    const segments = chemin.split('/')
    const possibles = ops.filter((o) => {
      const modele = o.chemin.split('/')
      return o.hote === hote && o.methode === methode && modele.length === segments.length
        && modele.every((m, i) => (m.startsWith('{') && segments[i] !== '') || m === segments[i])
    })
    // Un segment fixe l'emporte sur un paramètre.
    return possibles.sort((a, b) => a.chemin.split('{').length - b.chemin.split('{').length)[0]
  }

  private schema(cle: string, schema: unknown): ValidateFunction {
    let v = this.schemas.get(cle)
    if (!v) {
      v = this.ajv.compile({ ...(strict(schema ?? {}) as Json), $defs: this.defs })
      this.schemas.set(cle, v)
    }
    return v
  }
}
