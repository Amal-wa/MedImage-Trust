package tn.medimagetrust.iam.mfa;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Codes de secours : 10 codes de 10 caractères tirés par {@link SecureRandom} dans un alphabet de 31 symboles sans
 * caractère ambigu (ni 0/O, ni 1/I/L), soit environ 49 bits chacun. Montrés une seule fois ; stockés en Argon2id
 * (PHC) sur leurs octets ASCII, comme un mot de passe ; à usage unique.
 */
public final class RecoveryCodes {

    /** Nombre de codes. */
    public static final int COUNT = 10;
    /** Longueur d'un code. */
    public static final int LENGTH = 10;

    private static final char[] ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789".toCharArray();
    private static final Pattern CODE = Pattern.compile("[A-HJKMNP-Z2-9]{10}");

    private RecoveryCodes() {
    }

    /** 10 codes neufs, en clair (à montrer une fois, puis à hacher). */
    public static List<String> generate(SecureRandom random) {
        List<String> codes = new ArrayList<>(COUNT);
        for (int i = 0; i < COUNT; i++) {
            char[] c = new char[LENGTH];
            for (int j = 0; j < LENGTH; j++) {
                c[j] = ALPHABET[random.nextInt(ALPHABET.length)];
            }
            codes.add(new String(c));
        }
        return List.copyOf(codes);
    }

    /**
     * Entrée de l'utilisateur ramenée à la forme canonique (majuscules, sans espace ni tiret).
     *
     * @return la forme canonique, ou {@code null} si ce n'est pas un code de secours possible
     */
    public static String canonical(String input) {
        if (input == null || input.length() > 32) {
            return null;
        }
        String s = input.replace(" ", "").replace("-", "").toUpperCase(Locale.ROOT);
        return CODE.matcher(s).matches() ? s : null;
    }

    /** Entrée d'Argon2id : octets ASCII de la forme canonique (10 octets). */
    public static byte[] hashInput(String canonicalCode) {
        return canonicalCode.getBytes(StandardCharsets.US_ASCII);
    }
}
