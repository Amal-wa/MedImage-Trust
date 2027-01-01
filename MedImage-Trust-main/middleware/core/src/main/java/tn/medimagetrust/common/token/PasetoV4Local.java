package tn.medimagetrust.common.token;

import org.bouncycastle.crypto.digests.Blake2bDigest;
import org.bouncycastle.crypto.engines.XChaCha20Engine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

/**
 * Jetons PASETO {@code v4.local} (spécification PASETO, version 4, « local ») : chiffrement authentifié par
 * XChaCha20 et BLAKE2b, composés exactement comme la spécification le décrit. Les primitives viennent de Bouncy Castle
 * ({@code XChaCha20Engine}, {@code Blake2bDigest} avec clé) : aucune n'est réécrite ici.
 *
 * <pre>
 * h        = "v4.local."
 * n        = 32 octets aléatoires
 * tmp      = BLAKE2b-448(clé = k, "paseto-encryption-key" ‖ n) ; Ek = tmp[0..32), n2 = tmp[32..56)
 * Ak       = BLAKE2b-256(clé = k, "paseto-auth-key-for-aead" ‖ n)
 * c        = XChaCha20(m, nonce = n2, clé = Ek)
 * t        = BLAKE2b-256(clé = Ak, PAE(h, n, c, f, i))
 * jeton    = h ‖ b64url(n ‖ c ‖ t) [ ‖ "." ‖ b64url(f) ]
 * </pre>
 *
 * <p>Déchiffrement : en-tête contrôlé avant tout décodage (seul {@code v4.local.} est accepté : aucune confusion
 * d'algorithme), étiquette recalculée et comparée en temps constant <b>avant</b> tout déchiffrement. Toute erreur lève
 * {@link InvalidTokenException}, au message unique.</p>
 */
public final class PasetoV4Local {

    /** En-tête unique accepté. */
    public static final String HEADER = "v4.local.";

    /** Longueur d'une clé symétrique v4 (256 bits). */
    public static final int KEY_LENGTH = 32;

    static final int NONCE_LENGTH = 32;
    static final int TAG_LENGTH = 32;
    static final int MAX_TOKEN_LENGTH = 8192;

    private static final byte[] HEADER_BYTES = HEADER.getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ENCRYPTION_KEY_INFO = "paseto-encryption-key".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] AUTH_KEY_INFO = "paseto-auth-key-for-aead".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] EMPTY = new byte[0];

    private PasetoV4Local() {
    }

    /** Message et pied d'un jeton authentifié puis déchiffré. */
    public record Decrypted(byte[] message, byte[] footer) {
        public Decrypted {
            message = message.clone();
            footer = footer.clone();
        }

        @Override
        public byte[] message() {
            return message.clone();
        }

        @Override
        public byte[] footer() {
            return footer.clone();
        }

        @Override
        public String toString() {
            return "Decrypted[contenu masqué]";
        }
    }

    /**
     * Chiffre un message.
     *
     * @param message           charge utile (non nulle)
     * @param key               clé symétrique de 32 octets
     * @param footer            pied (null ou vide : pas de pied) ; authentifié, non chiffré
     * @param implicitAssertion assertion implicite (null ou vide : aucune) ; authentifiée, absente du jeton
     * @param random            source du nonce de 32 octets
     */
    public static String encrypt(byte[] message, byte[] key, byte[] footer, byte[] implicitAssertion,
                                 SecureRandom random) {
        byte[] nonce = new byte[NONCE_LENGTH];
        Objects.requireNonNull(random, "random").nextBytes(nonce);
        return encrypt(message, key, footer, implicitAssertion, nonce);
    }

    /** Chiffrement avec un nonce donné : vecteurs officiels seulement (un nonce ne doit jamais resservir). */
    static String encrypt(byte[] message, byte[] key, byte[] footer, byte[] implicitAssertion, byte[] nonce) {
        Objects.requireNonNull(message, "message");
        requireKey(key);
        if (nonce == null || nonce.length != NONCE_LENGTH) {
            throw new IllegalArgumentException("Nonce de 32 octets attendu");
        }
        byte[] f = footer == null ? EMPTY : footer;
        byte[] i = implicitAssertion == null ? EMPTY : implicitAssertion;
        byte[] tmp = blake2b(56, key, ENCRYPTION_KEY_INFO, nonce);
        byte[] ek = Arrays.copyOfRange(tmp, 0, 32);
        byte[] n2 = Arrays.copyOfRange(tmp, 32, 56);
        byte[] ak = blake2b(32, key, AUTH_KEY_INFO, nonce);
        try {
            byte[] c = xchacha20(ek, n2, message);
            byte[] t = blake2b(32, ak, Pae.encode(HEADER_BYTES, nonce, c, f, i));
            byte[] body = new byte[nonce.length + c.length + t.length];
            System.arraycopy(nonce, 0, body, 0, nonce.length);
            System.arraycopy(c, 0, body, nonce.length, c.length);
            System.arraycopy(t, 0, body, nonce.length + c.length, t.length);
            String token = HEADER + Base64Url.encode(body);
            return f.length == 0 ? token : token + "." + Base64Url.encode(f);
        } finally {
            Arrays.fill(tmp, (byte) 0);
            Arrays.fill(ek, (byte) 0);
            Arrays.fill(ak, (byte) 0);
        }
    }

    /**
     * Authentifie puis déchiffre un jeton.
     *
     * @throws InvalidTokenException pour toute cause d'échec (format, en-tête, étiquette, clé)
     */
    public static Decrypted decrypt(String token, byte[] key, byte[] implicitAssertion) {
        byte[] ek = null;
        byte[] ak = null;
        byte[] tmp = null;
        try {
            requireKey(key);
            Parts p = split(token);
            byte[] i = implicitAssertion == null ? EMPTY : implicitAssertion;
            ak = blake2b(32, key, AUTH_KEY_INFO, p.nonce);
            byte[] expected = blake2b(32, ak, Pae.encode(HEADER_BYTES, p.nonce, p.ciphertext, p.footer, i));
            if (!MessageDigest.isEqual(expected, p.tag)) {
                throw new InvalidTokenException();
            }
            tmp = blake2b(56, key, ENCRYPTION_KEY_INFO, p.nonce);
            ek = Arrays.copyOfRange(tmp, 0, 32);
            byte[] n2 = Arrays.copyOfRange(tmp, 32, 56);
            return new Decrypted(xchacha20(ek, n2, p.ciphertext), p.footer);
        } catch (InvalidTokenException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new InvalidTokenException();
        } finally {
            wipe(ek);
            wipe(ak);
            wipe(tmp);
        }
    }

    /**
     * Pied d'un jeton <b>non authentifié</b>, lu seulement pour choisir la clé ({@code k4.lid}). L'en-tête et le format
     * sont contrôlés comme pour {@link #decrypt}.
     *
     * @throws InvalidTokenException jeton mal formé
     */
    public static byte[] unverifiedFooter(String token) {
        try {
            return split(token).footer;
        } catch (InvalidTokenException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new InvalidTokenException();
        }
    }

    private record Parts(byte[] nonce, byte[] ciphertext, byte[] tag, byte[] footer) {
    }

    private static Parts split(String token) {
        // En-tête, avant tout décodage : seul v4.local. est accepté.
        if (token == null || token.length() > MAX_TOKEN_LENGTH || !token.startsWith(HEADER)) {
            throw new InvalidTokenException();
        }
        String rest = token.substring(HEADER.length());
        int dot = rest.indexOf('.');
        String payload = dot < 0 ? rest : rest.substring(0, dot);
        String footerText = dot < 0 ? null : rest.substring(dot + 1);
        if (footerText != null && (footerText.isEmpty() || footerText.indexOf('.') >= 0)) {
            throw new InvalidTokenException();
        }
        byte[] body = Base64Url.decode(payload);
        if (body.length < NONCE_LENGTH + TAG_LENGTH) {
            throw new InvalidTokenException();
        }
        byte[] nonce = Arrays.copyOfRange(body, 0, NONCE_LENGTH);
        byte[] c = Arrays.copyOfRange(body, NONCE_LENGTH, body.length - TAG_LENGTH);
        byte[] t = Arrays.copyOfRange(body, body.length - TAG_LENGTH, body.length);
        byte[] footer = footerText == null ? EMPTY : Base64Url.decode(footerText);
        return new Parts(nonce, c, t, footer);
    }

    private static void requireKey(byte[] key) {
        if (key == null || key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("Clé symétrique de 32 octets attendue");
        }
    }

    /** BLAKE2b avec clé (mode MAC de BLAKE2b, RFC 7693), sortie de {@code outBytes} octets. */
    private static byte[] blake2b(int outBytes, byte[] key, byte[]... parts) {
        Blake2bDigest d = new Blake2bDigest(key, outBytes, null, null);
        for (byte[] part : parts) {
            d.update(part, 0, part.length);
        }
        byte[] out = new byte[outBytes];
        d.doFinal(out, 0);
        return out;
    }

    private static byte[] xchacha20(byte[] key, byte[] nonce, byte[] in) {
        XChaCha20Engine engine = new XChaCha20Engine();
        engine.init(true, new ParametersWithIV(new KeyParameter(key), nonce));
        byte[] out = new byte[in.length];
        engine.processBytes(in, 0, in.length, out, 0);
        return out;
    }

    private static void wipe(byte[] b) {
        if (b != null) {
            Arrays.fill(b, (byte) 0);
        }
    }
}
