import type { EtatEmission, EtatImage, MotifEmission, MotifNonMarquable, RegleAlerte, Role } from '../api/types'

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
  A2: '≥ 3 rejets de fichiers suspects par un utilisateur en 1 h',
  A3: '≥ 3 extractions refusées en 1 h',
  A4: '4e émission dégradée ou refus de RONI en 24 h',
  A5: 'Changement de privilège',
  A6: 'Écart de SHA-256 d’un original',
  A7: 'Rupture de la chaîne du journal',
}

export function formatDate(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('fr-FR', { timeZone: 'UTC', timeZoneName: 'short' })
}
