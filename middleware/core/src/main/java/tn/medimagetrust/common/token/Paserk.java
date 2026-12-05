package tn.medimagetrust.common.token;

import org.bouncycastle.crypto.digests.Blake2bDigest;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;

/**
 * Sérialisation PASERK des clés de version 4 (spécification PASERK, types {@code k4.public}, {@code k4.pid} et
 * {@code k4.lid}).
 *
 * <pre>
 * k4.public = "k4.public." ‖ b64url(clé publique brute, 32 octets)
 * k4.pid    = "k4.pid."    ‖ b64url(BLAKE2b-264("k4.pid." ‖ k4.public))     (33 octets)
 * </pre>
 *
 * BLAKE2b vient de Bouncy Castle ({@code Blake2bDigest}) : aucune primitive n'est réécrite ici.
 */
public final class Paserk {

    /** Préfixe d'une clé publique v4. */
    public static final String K4_PUBLIC = "k4.public.";

    /** Préfixe d'un identifiant de clé publique v4. */
    public static final String K4_PID = "k4.pid.";

    /** Préfixe d'une clé symétrique v4 (jamais émise : sert seulement au calcul de {@code k4.lid}). */
    static final String K4_LOCAL = "k4.local.";

    /** Préfixe d'un identifiant de clé symétrique v4. */
    public static final String K4_LID = "k4.lid.";

    /** Taille du condensat de l'identifiant : 264 bits (33 octets, 44 caractères base64url). */
    static final int PID_BITS = 264;

    private Paserk() {
    }

    /** {@code k4.public.…} d'une clé publique Ed25519. */
    public static String k4Public(PublicKey key) {
        return K4_PUBLIC + Base64Url.encode(Ed25519Keys.raw(key));
    }

    /**
     * Lit une clé {@code k4.public.…}.
     *
     * @throws IllegalArgumentException préfixe d'une autre version ou d'un autre type, longueur différente de 32 octets
     */
    public static PublicKey parseK4Public(String paserk) {
        if (paserk == null || !paserk.startsWith(K4_PUBLIC)) {
            throw new IllegalArgumentException("PASERK k4.public attendu");
        }
        return Ed25519Keys.publicKey(Base64Url.decode(paserk.substring(K4_PUBLIC.length())));
    }

    /** {@code k4.pid.…} d'une clé publique Ed25519. */
    public static String k4Pid(PublicKey key) {
        return pidOf(k4Public(key));
    }

    /**
     * {@code k4.pid.…} à partir des octets bruts d'une clé publique.
     *
     * @throws IllegalArgumentException clé qui ne fait pas exactement 32 octets (clé tronquée, clé d'une autre version)
     */
    public static String k4PidOfRaw(byte[] rawPublicKey) {
        if (rawPublicKey == null || rawPublicKey.length != Ed25519Keys.KEY_LENGTH) {
            throw new IllegalArgumentException("Clé publique v4 de 32 octets attendue");
        }
        return pidOf(K4_PUBLIC + Base64Url.encode(rawPublicKey));
    }

    /**
     * {@code k4.lid.…} d'une clé symétrique v4 (spécification PASERK, type {@code k4.lid}) :
     * {@code "k4.lid." ‖ b64url(BLAKE2b-264("k4.lid." ‖ "k4.local." ‖ b64url(clé)))}. La clé elle-même n'est jamais
     * sérialisée hors de ce calcul.
     *
     * @throws IllegalArgumentException clé qui ne fait pas exactement 32 octets
     */
    public static String k4Lid(byte[] rawSymmetricKey) {
        if (rawSymmetricKey == null || rawSymmetricKey.length != PasetoV4Local.KEY_LENGTH) {
            throw new IllegalArgumentException("Clé symétrique v4 de 32 octets attendue");
        }
        return idOf(K4_LID, K4_LOCAL + Base64Url.encode(rawSymmetricKey));
    }

    private static String pidOf(String k4Public) {
        return idOf(K4_PID, k4Public);
    }

    private static String idOf(String prefix, String paserk) {
        byte[] header = prefix.getBytes(StandardCharsets.US_ASCII);
        byte[] data = paserk.getBytes(StandardCharsets.US_ASCII);
        Blake2bDigest digest = new Blake2bDigest(PID_BITS);
        digest.update(header, 0, header.length);
        digest.update(data, 0, data.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return prefix + Base64Url.encode(out);
    }
}
