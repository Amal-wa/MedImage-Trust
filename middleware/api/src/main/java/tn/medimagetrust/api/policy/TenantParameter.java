package tn.medimagetrust.api.policy;

import tn.medimagetrust.api.data.TenantPolicyRow;

import java.util.Arrays;
import java.util.Optional;
import java.util.function.Predicate;

/** Réglages modifiables par l'administrateur de l'établissement. Liste fermée, la même que {@code tenant_policy_set}. */
public enum TenantParameter {
    DEGRADED_EMISSION("emission_degradee", "degraded_emission_allowed", p -> p.degradedEmissionAllowed,
            "Autoriser l'émission d'une copie non marquée quand le marquage est impossible"),
    SECOND_PERSON("deuxieme_personne", "second_person_required", p -> p.secondPersonRequired,
            "Exiger que la RONI soit validée par une autre personne que celle qui a importé l'image"),
    BURNED_IN("texte_incruste", "burned_in_emission_allowed", p -> p.burnedInEmissionAllowed,
            "Autoriser, avec un motif à chaque demande, une copie non marquée si l'image porte une annotation ou un overlay, si sa zone utile est "
                    + "trop petite ou si sa RONI a été refusée (exige aussi l'émission dégradée)"),
    REJECT_UNMARKED("refus_copies_non_marquees", "reject_unmarked_copies", p -> p.rejectUnmarkedCopies,
            "Refuser les copies non marquées envoyées à l'établissement");

    private final String code;
    private final String column;
    private final Predicate<TenantPolicyRow> value;
    private final String description;

    TenantParameter(String code, String column, Predicate<TenantPolicyRow> value, String description) {
        this.code = code;
        this.column = column;
        this.value = value;
        this.description = description;
    }

    /** Nom dans l'API. */
    public String code() {
        return code;
    }

    /** Colonne de {@code tenant_policy}. */
    public String column() {
        return column;
    }

    public String description() {
        return description;
    }

    /** Valeur dans cette politique ; aucune politique enregistrée : faux partout. */
    public boolean in(Optional<TenantPolicyRow> policy) {
        return policy.filter(value).isPresent();
    }

    public static Optional<TenantParameter> of(String code) {
        return Arrays.stream(values()).filter(p -> p.code.equals(code)).findFirst();
    }
}
