package tn.medimagetrust.common.security;

import java.util.Set;

/**
 * Rôles de la plateforme, repris du dossier de spécification v2.6 (§1.4 « Parties prenantes et profils
 * utilisateurs » et §2.1 « Acteurs et privilèges »). Le visiteur n'a pas de rôle : il n'a pas de compte.
 *
 * <p>Aucune chaîne de rôle n'est écrite ailleurs : {@code @RolesAllowed} et les tests utilisent ces constantes.</p>
 */
public final class Roles {

    /** Importe, valide la RONI, émet en flux clinique, prépare les exports de recherche, extrait le lien (si habilité). */
    public static final String CLINICIEN = "clinicien";

    /** Reçoit, consulte et vérifie les images qui lui sont adressées ; importe. */
    public static final String SPECIALISTE = "specialiste";

    /** Reçoit des copies pseudonymisées explicitement autorisées pour la recherche. */
    public static final String CHERCHEUR = "chercheur";

    /** Lit alertes et journaux, analyse une copie suspecte, gère le registre des clés publiques. */
    public static final String RESPONSABLE_SECURITE = "responsable_securite";

    /** Gère comptes, rôles et paramètres ; aucun accès aux images ni aux clés. */
    public static final String ADMINISTRATEUR = "administrateur";

    /** Identité de service dédiée : accès technique strictement nécessaire. */
    public static final String SERVICE = "service";

    /** Tous les rôles connus ; un rôle hors de cette liste, présent dans un jeton, est ignoré. */
    public static final Set<String> ALL =
            Set.of(CLINICIEN, SPECIALISTE, CHERCHEUR, RESPONSABLE_SECURITE, ADMINISTRATEUR, SERVICE);

    private Roles() {
    }
}
