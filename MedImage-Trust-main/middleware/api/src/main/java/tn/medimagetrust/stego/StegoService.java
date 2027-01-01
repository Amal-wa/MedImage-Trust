package tn.medimagetrust.stego;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.Kid;
import tn.medimagetrust.embedding.EmbeddingProfile;
import tn.medimagetrust.embedding.EmbeddingSession;
import tn.medimagetrust.embedding.LsbChannel;
import tn.medimagetrust.embedding.Partitions;
import tn.medimagetrust.embedding.PixelImage;

/**
 * Jeton S : référence de dossier chiffrée dans la partition S (SEC-D01, dossier v2.6 §4.2 et §8.3).
 *
 * <p>Charge S de 64 octets (format 2), produite par {@link CryptoService#sealTokenS}, sans aucun octet en clair :</p>
 * <pre>
 *   nonce(12) ‖ chiffré(36) ‖ étiquette GCM(16)
 *   texte clair = référence de dossier(16) ‖ version(1) ‖ zéros(19)
 *   AAD = "MIT-S-v1" ‖ version(1) ‖ emissionId(16) ‖ issuerId(4) ‖ kid(2)
 * </pre>
 * <p>Sans la clé, S est indistinguable de 64 octets aléatoires : c'est aussi ce qu'écrit le flux recherche sans
 * autorisation ({@link #embedWithoutToken}). Le kid et la version ne sont pas dans S : l'appelant les fournit à la
 * lecture ({@link #extract}), avec l'identifiant d'émission et l'émetteur (le kid et l'émetteur lus dans W, la version dans
 * le registre d'émission, voir {@link #TOKEN_S_VERSION}). Toute anomalie lève la même {@link StegoException}.</p>
 *
 * <p>La référence de dossier n'apparaît jamais en clair dans les pixels ni dans un message ou un journal ;
 * {@link Token#toString()} la masque.</p>
 */
public final class StegoService {
    /**
     * Version du format du jeton S. Elle n'est écrite en clair ni dans S ni dans W (W n'a aucun champ libre) : elle
     * entre seulement dans l'AAD. À la lecture, l'appelant la fournit ; pour l'instant c'est cette constante, à
     * remplacer par la valeur du registre d'émission à l'intégration (prompt 14, voir {@code docs/watermark.md}).
     */
    public static final int TOKEN_S_VERSION = CryptoService.TOKEN_FORMAT_VERSION;
    /** Taille de la référence de dossier. */
    public static final int FOLDER_REFERENCE_BYTES = CryptoService.TOKEN_REFERENCE_BYTES;

    /**
     * Contenu d'un jeton S ouvert.
     *
     * @param folderReference référence opaque de dossier (16 octets, copie)
     * @param kid             version de clé du jeton
     */
    public record Token(byte[] folderReference, int kid) {
        public Token {
            folderReference = folderReference.clone();
        }

        /** Copie de la référence. */
        @Override
        public byte[] folderReference() { return folderReference.clone(); }

        /** La référence n'est jamais imprimée. */
        @Override
        public String toString() { return "Token[référence masquée]"; }

        @Override
        public boolean equals(Object o) {
            return o instanceof Token t && Arrays.equals(folderReference, t.folderReference) && kid == t.kid;
        }

        @Override
        public int hashCode() { return Objects.hash(Arrays.hashCode(folderReference), kid); }
    }

    private final CryptoService crypto;
    private final SecureRandom random;

    /** Service sur un {@link SecureRandom} par défaut. */
    public StegoService(CryptoService crypto) {
        this(crypto, new SecureRandom());
    }

    /** Service sur une source d'aléa donnée (qui doit être cryptographique). */
    public StegoService(CryptoService crypto, SecureRandom random) {
        this.crypto = Objects.requireNonNull(crypto, "crypto");
        this.random = Objects.requireNonNull(random, "aléa");
    }

    /**
     * Construit le jeton S et l'écrit dans la partition S de la session.
     *
     * @param session         session d'embedding ouverte, avant l'écriture de S
     * @param folderReference référence opaque de dossier, 16 octets
     * @param emissionId      identifiant d'émission, 16 octets
     * @param issuerId        identifiant de l'émetteur
     * @param kid             version de la clé de jeton
     * @throws IllegalArgumentException taille invalide ou kid inconnu (message fixe)
     */
    public void embed(EmbeddingSession session, byte[] folderReference, byte[] emissionId, int issuerId, int kid) {
        Objects.requireNonNull(session, "session");
        if (folderReference == null || folderReference.length != FOLDER_REFERENCE_BYTES) {
            throw new IllegalArgumentException("référence de 16 octets requise");
        }
        if (emissionId == null || emissionId.length != CryptoService.ID_BYTES) {
            throw new IllegalArgumentException("identifiant d'émission de 16 octets requis");
        }
        byte[] s = crypto.sealTokenS(Kid.check(kid), TOKEN_S_VERSION, emissionId, issuerId,
                folderReference);
        try {
            session.writeS(s);
        } finally {
            Arrays.fill(s, (byte) 0);
        }
    }

    /** Flux recherche sans autorisation : 64 octets aléatoires dans la partition S. */
    public void embedWithoutToken(EmbeddingSession session) {
        Objects.requireNonNull(session, "session");
        byte[] s = new byte[EmbeddingProfile.S_BYTES];
        random.nextBytes(s);
        session.writeS(s);
    }

    /**
     * Lit la partition S d'une copie et ouvre le jeton.
     *
     * @param copy       copie analysée (dans le domaine de valeurs de l'émission)
     * @param partitions partitions de la copie
     * @param emissionId identifiant d'émission fourni par l'appelant (registre), 16 octets
     * @param issuerId   émetteur de l'émission, fourni par l'appelant
     * @param kid        version de clé du jeton, fournie par l'appelant (lue dans W)
     * @param version    version du format du jeton, fournie par l'appelant (registre d'émission ;
     *                   {@link #TOKEN_S_VERSION} en attendant)
     * @throws StegoException pour toute anomalie, sans détail
     */
    public Token extract(PixelImage copy, Partitions partitions, byte[] emissionId, int issuerId, int kid,
                         int version) throws StegoException {
        byte[] s = null;
        byte[] reference = null;
        try {
            if (emissionId == null || emissionId.length != CryptoService.ID_BYTES) {
                throw new StegoException();
            }
            s = LsbChannel.reader(copy, partitions).readS();
            reference = crypto.openTokenS(kid, version, emissionId, issuerId, s);
            return new Token(reference, kid);
        } catch (StegoException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new StegoException(); // ni type ni message de la cause
        } finally {
            if (s != null) Arrays.fill(s, (byte) 0);
            if (reference != null) Arrays.fill(reference, (byte) 0);
        }
    }

}
