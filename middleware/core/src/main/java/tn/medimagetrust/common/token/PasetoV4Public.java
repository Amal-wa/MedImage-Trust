package tn.medimagetrust.common.token;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Objects;

/**
 * Jetons PASETO {@code v4.public} (spécification PASETO, version 4, « public ») : Ed25519 natif de la JCA, sans
 * autre bibliothèque.
 *
 * <pre>
 * h     = "v4.public."
 * m2    = PAE(h, m, f, i)
 * sig   = Ed25519.Sign(sk, m2)                      (64 octets)
 * jeton = h ‖ b64url(m ‖ sig) [ ‖ "." ‖ b64url(f) ]  (pied présent seulement s'il n'est pas vide)
 * </pre>
 *
 * <p><b>Confusion d'algorithme.</b> Seul l'en-tête {@code v4.public.} est accepté, et il est contrôlé
 * <em>avant</em> tout décodage : un jeton {@code v4.local.}, {@code v3.}, {@code v2.}… est refusé sans être lu.
 * L'algorithme n'est jamais choisi d'après le jeton.</p>
 *
 * <p>Toute erreur de vérification lève {@link InvalidTokenException}, au message unique.</p>
 */
public final class PasetoV4Public {

    /** En-tête unique accepté. */
    public static final String HEADER = "v4.public.";

    /** Longueur d'une signature Ed25519. */
    static final int SIGNATURE_LENGTH = 64;

    /** Longueur maximale d'un jeton lu (garde contre les entrées démesurées avant tout décodage). */
    static final int MAX_TOKEN_LENGTH = 8192;

    private static final byte[] HEADER_BYTES = HEADER.getBytes(StandardCharsets.US_ASCII);
    private static final byte[] EMPTY = new byte[0];

    private PasetoV4Public() {
    }

    /** Message et pied d'un jeton dont la signature a été vérifiée. */
    public record Verified(byte[] message, byte[] footer) {
        public Verified {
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
    }

    /**
     * Signe un message.
     *
     * @param message           charge utile (non nulle)
     * @param footer            pied (null ou vide : pas de pied)
     * @param implicitAssertion assertion implicite (null ou vide : aucune) ; signée mais absente du jeton
     * @param secretKey         clé privée Ed25519
     */
    public static String sign(byte[] message, byte[] footer, byte[] implicitAssertion, PrivateKey secretKey) {
        Objects.requireNonNull(message, "message");
        byte[] f = footer == null ? EMPTY : footer;
        byte[] i = implicitAssertion == null ? EMPTY : implicitAssertion;
        if (!Ed25519Keys.isEd25519(secretKey)) {
            throw new IllegalArgumentException("Clé privée Ed25519 attendue");
        }
        try {
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(secretKey);
            signer.update(Pae.encode(HEADER_BYTES, message, f, i));
            byte[] sig = signer.sign();
            byte[] body = Arrays.copyOf(message, Math.addExact(message.length, sig.length));
            System.arraycopy(sig, 0, body, message.length, sig.length);
            String token = HEADER + Base64Url.encode(body);
            return f.length == 0 ? token : token + "." + Base64Url.encode(f);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Signature Ed25519 impossible", e);
        }
    }

    /**
     * Vérifie un jeton et renvoie son message et son pied.
     *
     * @throws InvalidTokenException pour toute cause d'échec
     */
    public static Verified verify(String token, byte[] implicitAssertion, PublicKey publicKey) {
        try {
            Parts parts = split(token);
            if (!Ed25519Keys.isEd25519(publicKey)) {
                throw new InvalidTokenException();
            }
            byte[] i = implicitAssertion == null ? EMPTY : implicitAssertion;
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey);
            verifier.update(Pae.encode(HEADER_BYTES, parts.message, parts.footer, i));
            if (!verifier.verify(parts.signature)) {
                throw new InvalidTokenException();
            }
            return new Verified(parts.message, parts.footer);
        } catch (InvalidTokenException e) {
            throw e;
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new InvalidTokenException();
        }
    }

    /**
     * Pied d'un jeton <b>non vérifié</b>, lu seulement pour choisir la clé (paserkId). L'en-tête et le format sont contrôlés
     * comme pour {@link #verify}.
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

    private record Parts(byte[] message, byte[] signature, byte[] footer) {
    }

    private static Parts split(String token) {
        // 1. En-tête, avant tout décodage : seul v4.public. est accepté.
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
        if (body.length < SIGNATURE_LENGTH) {
            throw new InvalidTokenException();
        }
        byte[] message = Arrays.copyOfRange(body, 0, body.length - SIGNATURE_LENGTH);
        byte[] signature = Arrays.copyOfRange(body, body.length - SIGNATURE_LENGTH, body.length);
        byte[] footer = footerText == null ? EMPTY : Base64Url.decode(footerText);
        return new Parts(message, signature, footer);
    }
}
