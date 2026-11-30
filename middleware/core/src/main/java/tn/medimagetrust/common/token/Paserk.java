package tn.medimagetrust.common.token;

import org.bouncycastle.crypto.digests.Blake2bDigest;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;

/**
 * Sérialisation PASERK des clés publiques de version 4 (spécification PASERK, types {@code k4.public} et
 * {@code k4.pid}).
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

    private static String pidOf(String k4Public) {
        byte[] header = K4_PID.getBytes(StandardCharsets.US_ASCII);
        byte[] data = k4Public.getBytes(StandardCharsets.US_ASCII);
        Blake2bDigest digest = new Blake2bDigest(PID_BITS);
        digest.update(header, 0, header.length);
        digest.update(data, 0, data.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return K4_PID + Base64Url.encode(out);
    }
}
