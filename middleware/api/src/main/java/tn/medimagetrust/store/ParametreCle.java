package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * Liste fermée des paramètres d'un tenant, avec leurs bornes (table {@code parametre} de {@code V6__api_metier.sql} :
 * mêmes clés, mêmes bornes, ApiSchemaSyncTest). Toute autre clé est refusée.
 */
public enum ParametreCle {
    /** Nombre d'émissions dégradées tolérées sur 24 h avant l'alerte A4 (la suivante la déclenche). */
    SEUIL_A4("emission.degradee.seuil_a4", 1, 50, 3),
    /** Durée de conservation du journal d'audit, en jours. */
    CONSERVATION_JOURNAL("journal.conservation_jours", 365, 3650, 3650),
    /** Taille maximale d'un fichier importé, en octets. */
    TAILLE_MAX_IMPORT("import.taille_max_octets", 1_048_576, 83_886_080, 83_886_080);

    private final String code;
    private final int min;
    private final int max;
    private final int defaut;

    ParametreCle(String code, int min, int max, int defaut) {
        this.code = code;
        this.min = min;
        this.max = max;
        this.defaut = defaut;
    }

    /** Clé écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Borne basse incluse. */
    public int min() {
        return min;
    }

    /** Borne haute incluse. */
    public int max() {
        return max;
    }

    /** Valeur sans ligne en base. */
    public int defaut() {
        return defaut;
    }

    /** Valeur lue dans {@code valeur} si elle est un entier décimal dans les bornes ; vide sinon. */
    public OptionalInt parse(String valeur) {
        if (valeur == null || !valeur.matches("[0-9]{1,9}")) {
            return OptionalInt.empty();
        }
        int v = Integer.parseInt(valeur);
        return v >= min && v <= max ? OptionalInt.of(v) : OptionalInt.empty();
    }

    /** Paramètre de cette clé ; vide si la clé est hors liste. */
    public static Optional<ParametreCle> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
