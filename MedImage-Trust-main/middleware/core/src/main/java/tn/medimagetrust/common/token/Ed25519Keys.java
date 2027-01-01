package tn.medimagetrust.common.token;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * Conversion entre les clés Ed25519 de la JCA et leur forme brute de 32 octets (RFC 8032), utilisée par PASERK
 * {@code k4.public} et par JWK (RFC 8037). Aucune opération sur la courbe n'est faite ici : seule l'enveloppe
 * ASN.1 fixe (RFC 8410) est ajoutée ou retirée, et la JCA décode la clé.
 */
public final class Ed25519Keys {

    /** Longueur d'une clé publique (et d'une graine privée) Ed25519. */
    public static final int KEY_LENGTH = 32;

    /** SubjectPublicKeyInfo Ed25519 (RFC 8410) : SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING (32 octets) }. */
    private static final byte[] X509_PREFIX = {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    /** PrivateKeyInfo Ed25519 (RFC 8410) : version 0, OID 1.3.101.112, OCTET STRING { OCTET STRING (graine) }. */
    private static final byte[] PKCS8_PREFIX = {
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};

    private Ed25519Keys() {
    }

    /** Clé publique JCA à partir des 32 octets bruts. */
    public static PublicKey publicKey(byte[] raw) {
        requireLength(raw);
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(concat(X509_PREFIX, raw)));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Clé publique Ed25519 invalide");
        }
    }

    /** Clé privée JCA à partir de la graine de 32 octets. */
    public static PrivateKey privateKeyFromSeed(byte[] seed) {
        requireLength(seed);
        try {
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(concat(PKCS8_PREFIX, seed)));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Clé privée Ed25519 invalide");
        }
    }

    /** Les 32 octets bruts d'une clé publique Ed25519 de la JCA. */
    public static byte[] raw(PublicKey key) {
        if (!isEd25519(key)) {
            throw new IllegalArgumentException("Clé publique Ed25519 attendue");
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null || encoded.length != X509_PREFIX.length + KEY_LENGTH
                || !Arrays.equals(encoded, 0, X509_PREFIX.length, X509_PREFIX, 0, X509_PREFIX.length)) {
            throw new IllegalArgumentException("Clé publique Ed25519 attendue");
        }
        return Arrays.copyOfRange(encoded, X509_PREFIX.length, encoded.length);
    }

    /** Vrai pour une clé Ed25519 (algorithme {@code Ed25519} ou {@code EdDSA} avec les paramètres Ed25519). */
    static boolean isEd25519(Key key) {
        if (key == null) {
            return false;
        }
        if ("Ed25519".equals(key.getAlgorithm())) {
            return true;
        }
        if (key instanceof java.security.interfaces.EdECKey ed) {
            return "Ed25519".equalsIgnoreCase(ed.getParams().getName());
        }
        return false;
    }

    private static void requireLength(byte[] bytes) {
        if (bytes == null || bytes.length != KEY_LENGTH) {
            throw new IllegalArgumentException("Clé Ed25519 de 32 octets attendue");
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
