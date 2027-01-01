package tn.medimagetrust.iam.mfa;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Chiffrement au repos du secret TOTP : AES-256-GCM de la JCA, nonce de 96 bits tiré par {@link SecureRandom},
 * étiquette de 128 bits, {@code AAD = "MIT-TOTP-v1" ‖ identifiant du compte (16 octets)}. Format stocké :
 * {@code nonce(12) ‖ chiffré(20) ‖ étiquette(16)}, 48 octets.
 *
 * <p>La clé est lue par le fournisseur de clés ({@code iam.keys}), jamais en base. L'AAD lie le chiffré au compte :
 * un secret recopié sur un autre compte ne s'ouvre pas. Toute anomalie lève la même exception, sans détail.</p>
 */
public final class TotpSecretCipher {

    /** Taille du secret chiffré. */
    public static final int SEALED_BYTES = 12 + Totp.SECRET_BYTES + 16;

    private static final byte[] LABEL = "MIT-TOTP-v1".getBytes(StandardCharsets.US_ASCII);

    private final Supplier<SecretKey> key;
    private final SecureRandom random;

    public TotpSecretCipher(Supplier<SecretKey> key, SecureRandom random) {
        this.key = Objects.requireNonNull(key, "clé");
        this.random = Objects.requireNonNull(random, "aléa");
    }

    /** Chiffre un secret de 20 octets pour le compte. */
    public byte[] seal(UUID accountId, byte[] secret) {
        if (secret == null || secret.length != Totp.SECRET_BYTES) {
            throw new IllegalArgumentException("Secret TOTP invalide");
        }
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, requireAes(key.get()), new GCMParameterSpec(128, nonce));
            c.updateAAD(aad(accountId));
            byte[] ct = c.doFinal(secret);
            return ByteBuffer.allocate(SEALED_BYTES).put(nonce).put(ct).array();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Chiffrement du secret TOTP impossible");
        }
    }

    /** Déchiffre ; clé, compte ou chiffré faux : {@link IllegalStateException} sans détail. */
    public byte[] open(UUID accountId, byte[] sealed) {
        if (sealed == null || sealed.length != SEALED_BYTES) {
            throw new IllegalStateException("Secret TOTP illisible");
        }
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, requireAes(key.get()), new GCMParameterSpec(128, sealed, 0, 12));
            c.updateAAD(aad(accountId));
            return c.doFinal(sealed, 12, sealed.length - 12);
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new IllegalStateException("Secret TOTP illisible");
        }
    }

    private static SecretKey requireAes(SecretKey k) {
        if (k == null || !"AES".equalsIgnoreCase(k.getAlgorithm()) || k.getEncoded() == null
                || k.getEncoded().length != 32) {
            throw new IllegalStateException("Clé AES-256 du TOTP absente");
        }
        return k;
    }

    static byte[] aad(UUID accountId) {
        Objects.requireNonNull(accountId, "compte");
        ByteBuffer b = ByteBuffer.allocate(LABEL.length + 16);
        b.put(LABEL).putLong(accountId.getMostSignificantBits()).putLong(accountId.getLeastSignificantBits());
        byte[] out = b.array();
        return Arrays.copyOf(out, out.length);
    }
}
