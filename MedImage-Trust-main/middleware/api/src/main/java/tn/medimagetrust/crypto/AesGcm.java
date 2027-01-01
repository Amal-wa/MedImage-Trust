package tn.medimagetrust.crypto;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Chiffrement authentifié AES-256-GCM : nonce aléatoire de 96 bits + AAD. */
public final class AesGcm {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;
    private static final SecureRandom RANDOM = new SecureRandom();

    private AesGcm() {
    }

    public static SecretKey generateKey() {
        try {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(KEY_BYTES * 8, RANDOM);
            return generator.generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES indisponible", e);
        }
    }

    /** AAD à partir de l'identifiant d'objet : lie le chiffré à cet objet. */
    public static byte[] aadForObject(String objectId) {
        return objectId.getBytes(StandardCharsets.UTF_8);
    }

    /** Renvoie nonce (12 octets) || chiffré || tag (16 octets). */
    public static byte[] encrypt(SecretKey key, byte[] plaintext, byte[] aad) {
        requireAes256(key);
        try {
            byte[] nonce = new byte[NONCE_BYTES];
            RANDOM.nextBytes(nonce);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad);
            byte[] encrypted = cipher.doFinal(plaintext);

            byte[] out = new byte[Math.addExact(NONCE_BYTES, encrypted.length)];
            System.arraycopy(nonce, 0, out, 0, NONCE_BYTES);
            System.arraycopy(encrypted, 0, out, NONCE_BYTES, encrypted.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Chiffrement impossible", e);
        }
    }

    /** Déchiffre. Toute anomalie lève la même exception, sans détail sur la cause. */
    public static byte[] decrypt(SecretKey key, byte[] blob, byte[] aad) {
        requireAes256(key);
        if (blob.length < NONCE_BYTES + TAG_BYTES) {
            throw new IllegalArgumentException("Déchiffrement refusé");
        }
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, blob, 0, NONCE_BYTES));
            cipher.updateAAD(aad);
            return cipher.doFinal(blob, NONCE_BYTES, blob.length - NONCE_BYTES);
        } catch (AEADBadTagException e) {
            throw new IllegalArgumentException("Déchiffrement refusé");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Déchiffrement impossible", e);
        }
    }

    /**
     * Chiffre en flux vers {@code out}, même format que {@link #encrypt} : nonce tout de suite, étiquette à
     * {@link OutputStream#close()}, qui ne ferme pas {@code out}. Mémoire constante. Sans {@code close}, le résultat n'a pas
     * d'étiquette et ne se déchiffre jamais.
     */
    static OutputStream encrypting(SecretKey key, byte[] aad, OutputStream out) throws IOException {
        requireAes256(key);
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        Cipher cipher;
        try {
            cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Chiffrement impossible", e);
        }
        cipher.updateAAD(aad);
        out.write(nonce);
        return new Encrypting(cipher, out);
    }

    /** Flux de {@link #encrypting}. */
    private static final class Encrypting extends OutputStream {
        private static final int CHUNK = 64 * 1024;
        private final Cipher cipher;
        private final OutputStream out;
        private boolean closed;

        Encrypting(Cipher cipher, OutputStream out) {
            this.cipher = cipher;
            this.out = out;
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        /** Par morceaux : un grand tableau ne crée pas un chiffré aussi grand. */
        @Override
        public void write(byte[] data, int offset, int length) throws IOException {
            if (closed) {
                throw new IOException("flux fermé");
            }
            for (int done = 0; done < length; done += CHUNK) {
                byte[] sealed = cipher.update(data, offset + done, Math.min(CHUNK, length - done));
                if (sealed != null) {
                    out.write(sealed);
                }
            }
        }

        @Override
        public void close() throws IOException {
            if (closed) {
                return;
            }
            closed = true;
            try {
                out.write(cipher.doFinal());
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException("Chiffrement impossible", e);
            }
        }
    }

    /**
     * Comme {@link #decrypt(SecretKey, byte[], byte[])}, depuis un tampon (fichier projeté en mémoire) : un seul grand
     * tableau, celui du clair, rendu seulement si l'étiquette est valide.
     */
    static byte[] decrypt(SecretKey key, ByteBuffer blob, byte[] aad) {
        requireAes256(key);
        if (blob.remaining() < NONCE_BYTES + TAG_BYTES) {
            throw new IllegalArgumentException("Déchiffrement refusé");
        }
        byte[] nonce = new byte[NONCE_BYTES];
        blob.get(nonce);
        byte[] clear = new byte[blob.remaining() - TAG_BYTES];
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad);
            if (cipher.doFinal(blob, ByteBuffer.wrap(clear)) != clear.length) {
                throw new IllegalArgumentException("Déchiffrement refusé");
            }
            return clear;
        } catch (AEADBadTagException e) {
            throw new IllegalArgumentException("Déchiffrement refusé");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Déchiffrement impossible", e);
        }
    }

    private static void requireAes256(SecretKey key) {
        byte[] encoded = key.getEncoded();
        if (encoded == null || encoded.length != KEY_BYTES) {
            throw new IllegalArgumentException("Clé AES-256 (32 octets) requise");
        }
    }
}
