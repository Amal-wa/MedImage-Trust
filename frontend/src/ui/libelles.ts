import type { EtatEmission, EtatImage, Image, MotifEmission, MotifNonMarquable, MotifNonMarquee, MotifRefusRoni, RegleAlerte, Role, StatutQualification } from '../api/types'

export const ROLE_LABELS: Record<Role, string> = {
  clinicien: 'Clinicien',
  specialiste: 'Spécialiste',
  chercheur: 'Chercheur',
  responsable_securite: 'Responsable sécurité',
  administrateur: 'Administrateur',
}

export const ETAT_IMAGE: Record<EtatImage, string> = {
  analyse_en_cours: 'Analyse en cours',
  roni_proposee: 'RONI proposée, à valider',
  marquable: 'Marquable (RONI validée)',
  non_marquable: 'Non marquable',
}

export const MOTIF_NON_MARQUABLE: Record<MotifNonMarquable, string> = {
  profil_non_pris_en_charge: 'Profil DICOM non pris en charge',
  annotation_incrustee: 'Annotation incrustée déclarée',
  overlay_present: 'Overlay ou courbe présent',
  capacite_insuffisante: 'Capacité de la RONI insuffisante (moins de 290 blocs 8 × 8)',
  roi_insuffisante: 'ROI inférieure à 5 % de l’image',
  roni_refusee: 'Proposition de RONI refusée par un utilisateur',
  controle_copie_echec: 'Contrôle de la copie en échec',
  marquage_impossible: 'Marquage impossible : essai en échec à l’import',
}

export const MOTIF_REFUS_RONI: Record<MotifRefusRoni, string> = {
  zone_utile_couverte: 'La RONI couvre une zone utile au diagnostic',
  masque_incorrect: 'Le masque ne suit pas le fond de l’image',
  texte_incruste: 'Du texte est incrusté dans l’image',
  qualite_insuffisante: 'La qualité de l’image ne permet pas de juger',
  autre: 'Autre raison',
}

export const ETAT_EMISSION: Record<EtatEmission, string> = {
  en_cours: 'En cours',
  emise: 'Émise',
  emise_degradee: 'Émise en mode dégradé (copie non marquée)',
  annulee: 'Annulée',
  refusee: 'Refusée',
}

export const MOTIF_EMISSION: Record<MotifEmission, string> = {
  image_non_marquable: 'Image non marquable',
  marquage_echec: 'Échec du marquage',
  controle_copie_echec: 'Contrôle de la copie en échec',
  protocole_non_autorise: 'Protocole non autorisé',
  identifiant_residuel: 'Identifiant direct résiduel',
  attestation_absente: 'Attestation absente',
  original_altere: 'Original altéré (SHA-256 différent)',
  mode_degrade_interdit: 'Mode dégradé interdit par l’établissement',
  service_non_configure: 'Service non configuré : clé absente',
  depot_refuse: 'Dépôt refusé : le destinataire n’est plus joignable',
  delai_depasse: 'Délai dépassé',
  refusee_par_destinataire: 'L’établissement destinataire refuse les copies non marquées',
  texte_incruste_interdit: 'Copie non marquée de cette image non autorisée par l’établissement',
}

export const MOTIF_NON_MARQUEE: Record<MotifNonMarquee, string> = {
  urgence: 'Urgence',
  avis_diagnostique: 'Avis diagnostique attendu',
  continuite_soins: 'Continuité des soins',
}

/** Libellés connus des motifs de vérification (§8.4) ; le code reçu est toujours affiché tel quel à côté. */
export const MOTIF_VERIFICATION: Record<string, string> = {
  preuve_valide: 'Preuve valide',
  preuve_absente: 'Preuve absente',
  format_invalide: 'Format de preuve invalide',
  version_inconnue: 'Version de preuve inconnue',
  cle_inconnue: 'Clé inconnue',
  cle_expiree: 'Clé expirée à la date d’émission',
  cle_revoquee: 'Clé révoquée',
  signature_invalide: 'Signature invalide',
  masque_modifie: 'Masque RONI modifié',
  roi_modifiee: 'ROI modifiée',
  partition_s_modifiee: 'Partition S (jeton) modifiée',
  profil_non_pris_en_charge: 'Profil DICOM non pris en charge',
}

/** Règles d'alerte de SEC07. */
export const REGLES_ALERTE: Record<RegleAlerte, string> = {
  A1: '≥ 5 échecs de connexion en 5 min sur un compte',
  A1B: '≥ 20 échecs de connexion en 1 h sur un compte',
  A2: '≥ 3 rejets de fichiers suspects par un utilisateur en 1 h',
  A3: '≥ 3 extractions refusées en 1 h',
  A4: '4e émission dégradée ou refus de RONI en 24 h',
  A5: 'Changement de privilège',
  A6: 'Écart de SHA-256 d’un original',
  A7: 'Rupture de la chaîne du journal ou de ses ancrages',
  ANCHOR_FAILURE: 'Ancrage quotidien du journal impossible',
  VERIFICATION_STALE: 'Journal non vérifié depuis plus de 26 h',
  DEGRADED_EMISSION: 'Copie non marquée émise',
  SAME_ORIGIN_ACTIVATION: 'Compte activé depuis le poste de l’administrateur',
  SERVICE_NOT_CONFIGURED: 'Import ou émission refusé : établissement sans clé utilisable',
  ORPHAN_FILES: 'Fichiers chiffrés sans ligne en base',
  KEY_NOT_EXPORTED: 'Clé active sans export hors ligne',
  ORIGIN_FAILURES: 'Connexions refusées sur plusieurs comptes depuis une même origine',
  SUCCESS_AFTER_FAILURES: 'Connexion réussie juste après une série de refus : à traiter en premier',
  LIMIT_EXCEEDED: 'Limite d’usage dépassée plusieurs fois',
  EMISSION_LIMITED: 'Émission clinique refusée par la limite d’usage : copie non partie',
}

/** Statuts de qualification d'une alerte (BF10). */
export const STATUTS_QUALIFICATION: Record<StatutQualification, string> = {
  examinee: 'Examinée',
  faux_positive: 'Faux positif',
  enquete_ouverte: 'Enquête ouverte',
}

/** Fin de l'identifiant technique : distingue deux images de même modalité et de mêmes dimensions. */
export function imageCourte(i: Pick<Image, 'id'>): string {
  return i.id.slice(-8)
}

/** Libellé d'une image, sans aucun texte venu du fichier : modalité, dimensions, date d'import, identifiant court. */
export function imageLabel(i: Image): string {
  return `${i.modalite} ${i.colonnes} × ${i.lignes}, importée le ${formatDate(i.importeeLe)} (image ${imageCourte(i)})`
}

export function formatDate(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('fr-FR', { timeZone: 'UTC', timeZoneName: 'short' })
}
