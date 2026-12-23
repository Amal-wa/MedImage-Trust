package tn.medimagetrust.iam.account;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Code d'activation : 16 caractères tirés par {@link SecureRandom} dans un alphabet de 31 symboles sans caractère ambigu
 * (celui des codes de secours), soit environ 79 bits. Montré une seule fois, en quatre groupes.
 */
public final class ActivationCode {

    private static final char[] ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789".toCharArray();
    private static final int LENGTH = 16;
    private static final int GROUP = 4;
    private static final Pattern CODE = Pattern.compile("[A-HJKMNP-Z2-9]{16}");

    private ActivationCode() {
    }

    /** Code neuf, sous sa forme canonique. */
    static String generate(SecureRandom random) {
        StringBuilder out = new StringBuilder(LENGTH);
        for (int i = 0; i < LENGTH; i++) {
            out.append(ALPHABET[random.nextInt(ALPHABET.length)]);
        }
        return out.toString();
    }

    /** Forme montrée : {@code XXXX-XXXX-XXXX-XXXX}. */
    static String display(String canonical) {
        return canonical.replaceAll("(.{" + GROUP + "})(?!$)", "$1-");
    }

    /** Saisie ramenée à la forme canonique (majuscules, sans espace ni tiret), ou {@code null}. */
    static String canonical(String input) {
        if (input == null || input.length() > 2 * LENGTH) {
            return null;
        }
        String s = input.replace(" ", "").replace("-", "").toUpperCase(Locale.ROOT);
        return CODE.matcher(s).matches() ? s : null;
    }

    /** Entrée d'Argon2id : octets ASCII de la forme canonique. */
    static byte[] hashInput(String canonical) {
        return canonical.getBytes(StandardCharsets.US_ASCII);
    }
}
