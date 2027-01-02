// Types du contrat openapi/medimage.yaml (écrits à la main ; tests/unit/contract.test.ts vérifie que chaque chemin
// appelé par la PWA existe dans le contrat).

export type Role = 'clinicien' | 'specialiste' | 'chercheur' | 'responsable_securite' | 'administrateur'
export const ROLES: readonly Role[] = ['clinicien', 'specialiste', 'chercheur', 'responsable_securite', 'administrateur']

export type Flux = 'clinique' | 'recherche'
export type Modalite = 'CR' | 'DX' | 'CT' | 'MR' | 'MG'
export type EtatImage = 'analyse_en_cours' | 'roni_proposee' | 'marquable' | 'non_marquable'

export type MotifNonMarquable =
  | 'profil_non_pris_en_charge'
  | 'annotation_incrustee'
  | 'overlay_present'
  | 'capacite_insuffisante'
  | 'roi_insuffisante'
  | 'roni_refusee'
  | 'controle_copie_echec'
  | 'marquage_impossible'

export interface Image {
  id: string
  etat: EtatImage
  motifNonMarquable?: MotifNonMarquable
  modalite: Modalite
  lignes: number
  colonnes: number
  /** Référence opaque tirée à l'import ; reçue par le clinicien seulement, jamais dans la liste. */
  referenceDossier?: string
  importeeLe: string
  sha256: string
  roni?: { blocs: number; blocsRequis: number; versionProfil: string }
  /** Présent si une autre personne doit valider la RONI (politique de l'établissement) ; absent de la liste. */
  validationAutrePersonne?: true
}

/** Page d'une liste ; `suivant` absent : dernière page. */
export interface PageImages {
  images: Image[]
  suivant?: string
}

export const MOTIFS_REFUS_RONI = [
  'zone_utile_couverte',
  'masque_incorrect',
  'texte_incruste',
  'qualite_insuffisante',
  'autre',
] as const
export type MotifRefusRoni = (typeof MOTIFS_REFUS_RONI)[number]

export type DecisionRoni =
  | { decision: 'valider'; aucunTexteIncruste: true }
  | { decision: 'refuser'; motif: MotifRefusRoni }

export interface Destinataire {
  id: string
  libelle: string
  etablissement: string
  flux: Flux
}

export interface Protocole {
  id: string
  libelle: string
  laboratoireId: string
  jetonAutorise: boolean
}

export type EtatEmission = 'en_cours' | 'emise' | 'emise_degradee' | 'annulee' | 'refusee'
export type MotifEmission =
  | 'image_non_marquable'
  | 'marquage_echec'
  | 'controle_copie_echec'
  | 'protocole_non_autorise'
  | 'identifiant_residuel'
  | 'attestation_absente'
  | 'original_altere'
  | 'mode_degrade_interdit'
  | 'service_non_configure'
  | 'depot_refuse'
  | 'delai_depasse'
  | 'refusee_par_destinataire'
  | 'texte_incruste_interdit'

/** Raison d'une émission sans marque soumise au réglage de l'établissement. */
export type MotifNonMarquee = 'urgence' | 'avis_diagnostique' | 'continuite_soins'

export interface Emission {
  id: string
  imageId: string
  destinataireId: string
  flux: Flux
  etat: EtatEmission
  motif?: MotifEmission
  creeeLe: string
}

export interface CopieRecue {
  id: string
  flux: Flux
  emetteur: string
  recueLe: string
  modalite: Modalite
  degradee: boolean
}

export interface PageCopies {
  copies: CopieRecue[]
  suivant?: string
}

export type EtatTraitement = 'en_cours' | 'termine' | 'echec'

export type MotifVerification =
  | 'preuve_valide'
  | 'preuve_absente'
  | 'format_invalide'
  | 'version_inconnue'
  | 'cle_inconnue'
  | 'cle_expiree'
  | 'cle_revoquee'
  | 'signature_invalide'
  | 'masque_modifie'
  | 'roi_modifiee'
  | 'partition_s_modifiee'
  | 'profil_non_pris_en_charge'

export interface Verification {
  id: string
  etat: EtatTraitement
  verdict?: 'conforme' | 'non_conforme'
  motif?: string
  sha256?: string
}

export interface LienPatient {
  reference: string
  sha256: string
}

export interface Accuse {
  destinataireId: string
  libelle: string
  score: number
  confiance: 'elevee' | 'moyenne' | 'faible'
}

export interface Analyse {
  id: string
  etat: EtatTraitement
  resultat?: 'attribue' | 'incertain' | 'impossible'
  seuil?: number
  accuses?: Accuse[]
  sha256?: string
}

export type RegleAlerte =
  | 'A1'
  | 'A1B'
  | 'A2'
  | 'A3'
  | 'A4'
  | 'A5'
  | 'A6'
  | 'A7'
  | 'ANCHOR_FAILURE'
  | 'VERIFICATION_STALE'
  | 'DEGRADED_EMISSION'
  | 'SAME_ORIGIN_ACTIVATION'
  | 'SERVICE_NOT_CONFIGURED'
  | 'ORPHAN_FILES'
  | 'KEY_NOT_EXPORTED'
  | 'ORIGIN_FAILURES'
  | 'SUCCESS_AFTER_FAILURES'
  | 'LIMIT_EXCEEDED'
  | 'EMISSION_LIMITED'

export const STATUTS = ['examinee', 'faux_positive', 'enquete_ouverte'] as const
export type StatutQualification = (typeof STATUTS)[number]

/** Longueur maximale du commentaire d'une qualification, en caractères Unicode, comme le serveur. */
export const COMMENTAIRE_MAX = 500

/** Qualification d'une alerte (BF10), enregistrée hors du journal ; auteur et date viennent du serveur. */
export interface Qualification {
  statut: StatutQualification
  commentaire: string | null
  auteur: string
  horodatage: string
}

export interface Alerte {
  id: string
  regle: RegleAlerte
  horodatage: string
  gravite: 'haute' | 'moyenne' | 'basse'
  acteur?: string
  detail?: string
  /** Fois où le même cas s'est présenté ; absent pour une règle qui ne les compte pas. */
  occurrences?: number
  derniereFois?: string
  correlationId?: string
  /** La plus récente ; null : jamais qualifiée. */
  qualification: Qualification | null
}

export interface EvenementAudit {
  id: string
  horodatage: string
  type: string
  acteur?: string
  ressource?: string
  resultat: 'succes' | 'refus' | 'echec'
  correlationId?: string
}

/** Page du journal ou des alertes, la plus récente d'abord ; `suivant` : numéro d'entrée. */
export interface PageJournal<T> {
  elements: T[]
  suivant?: string
}

/** Résultat d'une vérification du journal ; `anomalies` : les 20 premières. */
export interface VerificationChaine {
  valide: boolean
  verifieeLe: string
  entrees: number
  ancrages: number
  anomalies: { nature: string; entree?: string }[]
}

export interface Compte {
  id: string
  identifiant: string
  roles: Role[]
  etab: string
  actif: boolean
  etat: 'a_activer' | 'actif' | 'desactive'
  /** Échéance du code ouvert d'un compte à activer. */
  codeExpireLe?: string
}

export interface PageComptes {
  comptes: Compte[]
  suivant?: string
}

/** Compte et code d'activation à usage unique, rendu une seule fois. */
export interface CompteEtCode {
  compte: Compte
  codeActivation: string
  expireLe: string
}

export interface Parametre {
  cle:
    | 'emission_degradee' | 'deuxieme_personne' | 'texte_incruste' | 'refus_copies_non_marquees'
    | 'import_fichiers_compte' | 'import_fichiers_etablissement' | 'import_volume_compte' | 'import_volume_etablissement'
  /** `oui`, `non`, ou un entier pour un quota. */
  valeur: string
  /** Bornes d'un quota ; absentes pour un réglage oui ou non. */
  minimum?: number
  maximum?: number
  description: string
}

export type UsageCle = 'signature_w' | 'ancrage_journal'

export type MotifRevocation = 'compromission' | 'perte_de_controle' | 'erreur_enregistrement' | 'autre'

export interface ClePublique {
  kid: number
  etablissement: string
  usage: UsageCle
  clePublique: string
  valideDu: string
  valideAu?: string
  statut: 'active' | 'remplacee' | 'revoquee'
  revoqueeLe?: string
  motif?: MotifRevocation
}
