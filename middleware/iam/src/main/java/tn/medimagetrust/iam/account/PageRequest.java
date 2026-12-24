package tn.medimagetrust.iam.account;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Page demandée dans la liste des comptes. Seul endroit où le curseur et la taille reçus sont analysés : toujours, et avant
 * toute lecture de la liste. Une forme inattendue est un refus ({@link IllegalArgumentException}), jamais une valeur corrigée.
 *
 * <p>Le curseur n'est ni un secret ni un droit : il dit seulement où reprendre, dans l'établissement du jeton.</p>
 *
 * @param after place de la dernière ligne lue ; {@link #START} pour la première page
 * @param size  nombre de lignes, 1 à {@link #MAX_SIZE}
 */
public record PageRequest(String after, int size) {

    /** Avant la première ligne. */
    public static final String START = "";
    /** Taille d'une page si la requête n'en demande pas. */
    public static final int DEFAULT_SIZE = 50;
    /** Taille maximale d'une page. */
    public static final int MAX_SIZE = 100;

    private static final Pattern POSITION = Pattern.compile("[a-z0-9][a-z0-9._-]{2,63}");
    private static final Pattern SIZE = Pattern.compile("[1-9][0-9]?|100");

    public PageRequest {
        Objects.requireNonNull(after, "after");
        if (size < 1 || size > MAX_SIZE) {
            throw new IllegalArgumentException("Taille de page invalide");
        }
    }

    /** Page demandée par une requête ; un paramètre absent (null) prend sa valeur par défaut. */
    public static PageRequest parse(String cursor, String size) {
        return new PageRequest(parseCursor(cursor), parseSize(size));
    }

    /** Absent : première page. Vide ou mal formé : refus. */
    static String parseCursor(String cursor) {
        if (cursor == null) {
            return START;
        }
        if (!POSITION.matcher(cursor).matches()) {
            throw new IllegalArgumentException("Curseur invalide");
        }
        return cursor;
    }

    private static int parseSize(String size) {
        if (size == null) {
            return DEFAULT_SIZE;
        }
        if (!SIZE.matcher(size).matches()) {
            throw new IllegalArgumentException("Taille de page invalide");
        }
        return Integer.parseInt(size);
    }

    /** Lignes à lire : une de plus que la page, pour savoir s'il y a une suite. */
    int readLimit() {
        return Math.addExact(size, 1);
    }
}
