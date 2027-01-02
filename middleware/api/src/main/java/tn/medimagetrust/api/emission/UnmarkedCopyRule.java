package tn.medimagetrust.api.emission;

import java.util.Map;

/**
 * Règle d'une copie clinique non marquée, selon la cause qui rend l'image non marquable (RM05, AC09, F09).
 *
 * <p>Seul endroit de cette règle en Java. La base l'applique aussi, avec sa propre fonction {@code unmarked_copy_rule}
 * (V21) ; {@code UnmarkedCopyRulePostgresTest} compare les deux. Liste fermée : une cause absente ou inconnue est
 * interdite.</p>
 */
public enum UnmarkedCopyRule {

    /** Permise par défaut, avec l'attestation « aucun texte visible ». */
    ALLOWED("permise"),
    /** Interdite par défaut ; permise par le réglage de l'établissement, avec un motif à chaque demande. */
    WITH_SETTING("reglage"),
    /** Interdite, quel que soit le réglage. */
    FORBIDDEN("interdite");

    private static final Map<String, UnmarkedCopyRule> BY_CAUSE = Map.of(
            "capacite_insuffisante", ALLOWED,
            "marquage_impossible", ALLOWED,
            "overlay_present", WITH_SETTING,
            "roi_insuffisante", WITH_SETTING,
            "roni_refusee", WITH_SETTING,
            "annotation_incrustee", WITH_SETTING);

    private final String code;

    UnmarkedCopyRule(String code) {
        this.code = code;
    }

    /** Nom de la règle dans la base. */
    public String code() {
        return code;
    }

    /** Règle d'une cause ({@code image.not_markable_reason}) ; {@code null} : interdite. */
    public static UnmarkedCopyRule of(String cause) {
        return cause == null ? FORBIDDEN : BY_CAUSE.getOrDefault(cause, FORBIDDEN);
    }
}
