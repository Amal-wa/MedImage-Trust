package tn.medimagetrust.crypto;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;
import java.util.function.UnaryOperator;
import javax.crypto.SecretKey;

/**
 * Façade publique du module crypto. Toutes les clés sont dérivées de la KEK du kid ({@link KeyProvider}) à chaque
 * appel, par {@link KeyDerivation} ; aucune n'est conservée ni renvoyée en clair, sauf la paire de journal
 * ({@link #logKeyPair(int)}) destinée au seul service d'audit.
 *
 * <p>Un kid est un entier dans {@code [0, 65 535]} ({@link Kid}).</p>
 */
public final class CryptoService {

    /** Taille de l'identifiant d'émission ou de fichier. */
    public static final int ID_BYTES = 16;
    /** Taille de la référence de dossier opaque portée par le jeton S. */
    public static final int TOKEN_REFERENCE_BYTES = 16;
    /** Version du format du jeton S (format 2 : aucun octet en clair dans S). */
    public static final int TOKEN_FORMAT_VERSION = 0x02;
    /** Taille du texte clair du jeton S : référence (16) ‖ version (1) ‖ zéros (19). */
    public static final int TOKEN_PLAINTEXT_BYTES = 36;
    /** Taille du jeton S scellé, égale à la partition S : nonce (12) ‖ chiffré (36) ‖ étiquette (16). */
    public static final int TOKEN_SEALED_BYTES = 12 + TOKEN_PLAINTEXT_BYTES + 16;
    private static final int TOKEN_VERSION_OFFSET = TOKEN_REFERENCE_BYTES;

    private static final int NONCE_TAG_BYTES = 12 + 16;
    private static final String REFUSED = "Déchiffrement refusé";

    private final KeyProvider keyProvider;

    public CryptoService(KeyProvider keyProvider) {
        this.keyProvider = Objects.requireNonNull(keyProvider, "fournisseur de clés");
    }

    /** Empreinte SHA-256 d'un bloc de données (image, ROI, masque ou jeton). */
    public byte[] digest(byte[] data) {
        return Sha256.hash(data);
    }

    /** Kid actif de l'établissement (celui des nouvelles émissions et des nouveaux ancrages). */
    public int activeKid() {
        return Kid.check(keyProvider.activeKid());
    }

    // ---------------------------------------------------------------------------------------------- signature (SK)

    /** Canonicalise un JSON (RFC 8785) puis le signe avec la clé SK du kid actif. */
    public SignedPayload signCanonicalJson(String rawJson) {
        int kid = activeKid();
        byte[] canonical = Jcs.canonicalize(rawJson);
        return new SignedPayload(kid, canonical, Ed25519.sign(signingKeyPair(kid).getPrivate(), canonical));
    }

    /** Vérifie la signature Ed25519 d'un JSON canonicalisé avec la clé publique SK du kid. */
    public boolean verifyCanonicalJson(int kid, String rawJson, byte[] signature) {
        byte[] canonical = Jcs.canonicalize(rawJson);
        return Ed25519.verify(publicKey(kid), canonical, signature);
    }

    /**
     * Signe une charge binaire (charge fixe {@code MIT-W-v1} du module watermark, dossier v2.4 §8.3) avec la clé SK
     * du kid. Seul le kid actif peut signer : après rotation, un ancien kid ne sert plus qu'à vérifier.
     *
     * @throws IllegalArgumentException si {@code kid} n'est pas le kid actif ou si le message est nul
     */
    public byte[] signBytes(int kid, byte[] message) {
        if (message == null || Kid.check(kid) != activeKid()) {
            throw new IllegalArgumentException("Signature refusée");
        }
        return Ed25519.sign(signingKeyPair(kid).getPrivate(), message);
    }

    /** Vérifie une signature produite par {@link #signBytes(int, byte[])} ; {@code false} si elle est invalide. */
    public boolean verifyBytes(int kid, byte[] message, byte[] signature) {
        if (message == null || signature == null) {
            return false;
        }
        return Ed25519.verify(publicKey(kid), message, signature);
    }

    /** Clé publique SK du kid, pour le registre des clés publiques. */
    public PublicKey publicKey(int kid) {
        return signingKeyPair(kid).getPublic();
    }

    private KeyPair signingKeyPair(int kid) {
        return Ed25519.keyPairFromSeed(KeyDerivation.signingSeed(keyProvider, kid));
    }

    // ---------------------------------------------------------------------------------------------- journal (K_log)

    /**
     * Paire Ed25519 de signature des ancrages du journal, dérivée de la graine {@code MIT-LOG-v1} du kid. Réservée
     * au service d'audit ({@code CryptoLogKeyProvider}) ; ne jamais la journaliser ni la sérialiser.
     */
    public KeyPair logKeyPair(int kid) {
        return Ed25519.keyPairFromSeed(KeyDerivation.logSeed(keyProvider, kid));
    }

    /**
     * Paire Ed25519 d'ancrage d'une seule chaîne d'audit, dérivée de la KEK de la plateforme. Une signature faite pour une
     * chaîne n'est valide pour aucune autre. Même réserve que {@link #logKeyPair(int)}.
     */
    public KeyPair chainKeyPair(int kid, UUID chain) {
        return Ed25519.keyPairFromSeed(KeyDerivation.chainSeed(keyProvider, kid, ByteBuffer.allocate(ID_BYTES)
                .putLong(chain.getMostSignificantBits()).putLong(chain.getLeastSignificantBits()).array()));
    }

    // ---------------------------------------------------------------------------------------------- jeton S (K_tok)

    /**
     * Scelle la référence de dossier dans un jeton S de 64 octets, sans aucun octet en clair :
     * {@code nonce(12) ‖ chiffré(36) ‖ étiquette GCM(16)}, avec le texte clair
     * {@code référence(16) ‖ version(1) ‖ zéros(19)} (SEC-D01, dossier §4.2).
     *
     * <p>Sous-clé par émission {@code K_S = HKDF(K_tok, "MIT-S-v1" ‖ 0x00 ‖ emissionId)} (inchangée) ;
     * AAD = {@code "MIT-S-v1" ‖ version(1) ‖ emissionId(16) ‖ issuerId(4) ‖ kid(2)} ; nonce de 96 bits issu de
     * {@code SecureRandom}. Le kid et la version ne sont pas dans S : l'appelant les retrouve dans W.</p>
     *
     * @throws IllegalArgumentException taille invalide, version non prise en charge ou kid inconnu (message fixe)
     */
    public byte[] sealTokenS(int kid, int version, byte[] emissionId16, int issuerId, byte[] reference16) {
        if (reference16 == null || reference16.length != TOKEN_REFERENCE_BYTES) {
            throw new IllegalArgumentException("Référence de 16 octets requise");
        }
        if (version != TOKEN_FORMAT_VERSION) {
            throw new IllegalArgumentException("Version de jeton non prise en charge");
        }
        byte[] plaintext = new byte[TOKEN_PLAINTEXT_BYTES];
        try {
            System.arraycopy(reference16, 0, plaintext, 0, TOKEN_REFERENCE_BYTES);
            plaintext[TOKEN_VERSION_OFFSET] = (byte) version;
            return sealTokenPlaintext(kid, version, emissionId16, issuerId, plaintext);
        } finally {
            java.util.Arrays.fill(plaintext, (byte) 0);
        }
    }

    /** Scellement d'un texte clair de 36 octets déjà formé (tests du format : bourrage ou version altérés). */
    byte[] sealTokenPlaintext(int kid, int version, byte[] emissionId16, int issuerId, byte[] plaintext36) {
        if (plaintext36 == null || plaintext36.length != TOKEN_PLAINTEXT_BYTES) {
            throw new IllegalArgumentException("Texte clair de 36 octets requis");
        }
        SecretKey kS = KeyDerivation.subKey(KeyDerivation.kTok(keyProvider, kid), KeyDerivation.S_SUBKEY, emissionId16);
        byte[] sealed = AesGcm.encrypt(kS, plaintext36, tokenAad(kid, version, emissionId16, issuerId));
        if (sealed.length != TOKEN_SEALED_BYTES) {
            throw new IllegalStateException("taille de jeton inattendue");
        }
        return sealed;
    }

    /**
     * Ouvre un jeton S de 64 octets avec le kid et la version fournis par l'appelant, et renvoie la référence de
     * 16 octets. Toute anomalie (kid ou version faux, autre émission ou autre émetteur, octet modifié, version du
     * texte clair différente, octet de bourrage non nul, taille invalide) lève la même
     * {@link IllegalArgumentException}, sans détail ni cause ; aucune donnée partielle n'est renvoyée.
     */
    public byte[] openTokenS(int kid, int version, byte[] emissionId16, int issuerId, byte[] sealed64) {
        byte[] plaintext = null;
        try {
            if (sealed64 == null || sealed64.length != TOKEN_SEALED_BYTES || version != TOKEN_FORMAT_VERSION) {
                throw new IllegalArgumentException(REFUSED);
            }
            SecretKey kS = KeyDerivation.subKey(KeyDerivation.kTok(keyProvider, kid), KeyDerivation.S_SUBKEY,
                    emissionId16);
            plaintext = AesGcm.decrypt(kS, sealed64, tokenAad(kid, version, emissionId16, issuerId));
            // Contrôle en temps constant de la version et des zéros : tout écart donne le même refus.
            int diff = plaintext.length ^ TOKEN_PLAINTEXT_BYTES;
            if (diff == 0) {
                diff |= (plaintext[TOKEN_VERSION_OFFSET] & 0xFF) ^ version;
                for (int i = TOKEN_VERSION_OFFSET + 1; i < TOKEN_PLAINTEXT_BYTES; i++) {
                    diff |= plaintext[i];
                }
            }
            if (diff != 0) {
                throw new IllegalArgumentException(REFUSED);
            }
            return java.util.Arrays.copyOf(plaintext, TOKEN_REFERENCE_BYTES);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(REFUSED);
        } finally {
            if (plaintext != null) java.util.Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * {@code "MIT-S-v1" ‖ version(1) ‖ emissionId(16) ‖ issuerId(4, gros-boutiste) ‖ kid(2, gros-boutiste)} :
     * 31 octets.
     */
    static byte[] tokenAad(int kid, int version, byte[] emissionId16, int issuerId) {
        byte[] label = KeyDerivation.S_SUBKEY.getBytes(StandardCharsets.US_ASCII);
        byte[] id = checkedId(emissionId16);
        byte[] k = Kid.toBytes(kid);
        if (version < 0 || version > 0xFF) {
            throw new IllegalArgumentException("version hors limites");
        }
        byte[] aad = new byte[label.length + 1 + ID_BYTES + 4 + Kid.BYTES];
        int p = 0;
        System.arraycopy(label, 0, aad, p, label.length);
        p += label.length;
        aad[p++] = (byte) version;
        System.arraycopy(id, 0, aad, p, ID_BYTES);
        p += ID_BYTES;
        aad[p++] = (byte) (issuerId >>> 24);
        aad[p++] = (byte) (issuerId >>> 16);
        aad[p++] = (byte) (issuerId >>> 8);
        aad[p++] = (byte) issuerId;
        System.arraycopy(k, 0, aad, p, Kid.BYTES);
        return aad;
    }

    // ---------------------------------------------------------------------------------------------- fichiers (K_store)

    /**
     * Chiffre un fichier au repos. Renvoie nonce(12) ‖ chiffré ‖ étiquette(16).
     *
     * <p>Clé par fichier {@code HKDF(K_store, "MIT-FILE-v1" ‖ 0x00 ‖ fileId)} ;
     * AAD = {@code "MIT-FILE-v1" ‖ fileId(16) ‖ kid(2)} (dossier v2.4, §8.2).</p>
     */
    public byte[] encryptFile(int kid, byte[] fileId16, byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Données requises");
        }
        return AesGcm.encrypt(fileKey(kid, fileId16), data, fileAad(kid, fileId16));
    }

    /**
     * Comme {@link #encryptFile(int, byte[], byte[])}, en flux : ce qui est écrit dans le flux rendu sort chiffré dans
     * {@code out}, sans copie en mémoire. L'étiquette est écrite à la fermeture du flux rendu ; {@code out} reste ouvert.
     */
    public OutputStream encryptFile(int kid, byte[] fileId16, OutputStream out) throws IOException {
        return AesGcm.encrypting(fileKey(kid, fileId16), fileAad(kid, fileId16), out);
    }

    /** Déchiffre un fichier ; toute anomalie lève la même {@link IllegalArgumentException}, sans détail. */
    public byte[] decryptFile(int kid, byte[] fileId16, byte[] sealed) {
        try {
            if (sealed == null || sealed.length < NONCE_TAG_BYTES) {
                throw new IllegalArgumentException(REFUSED);
            }
            return AesGcm.decrypt(fileKey(kid, fileId16), sealed, fileAad(kid, fileId16));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(REFUSED);
        }
    }

    /** Comme {@link #decryptFile(int, byte[], byte[])}, depuis un fichier projeté en mémoire. */
    public byte[] decryptFile(int kid, byte[] fileId16, ByteBuffer sealed) {
        try {
            return AesGcm.decrypt(fileKey(kid, fileId16), sealed, fileAad(kid, fileId16));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(REFUSED);
        }
    }

    private SecretKey fileKey(int kid, byte[] fileId16) {
        return KeyDerivation.subKey(KeyDerivation.kStore(keyProvider, kid), KeyDerivation.FILE_SUBKEY, fileId16);
    }

    /** {@code "MIT-FILE-v1" ‖ fileId(16) ‖ kid(2, gros-boutiste)}. */
    static byte[] fileAad(int kid, byte[] fileId16) {
        byte[] label = KeyDerivation.FILE_SUBKEY.getBytes(StandardCharsets.US_ASCII);
        byte[] id = checkedId(fileId16);
        byte[] k = Kid.toBytes(kid);
        byte[] aad = new byte[label.length + ID_BYTES + Kid.BYTES];
        System.arraycopy(label, 0, aad, 0, label.length);
        System.arraycopy(id, 0, aad, label.length, ID_BYTES);
        System.arraycopy(k, 0, aad, label.length + ID_BYTES, Kid.BYTES);
        return aad;
    }

    private static byte[] checkedId(byte[] id16) {
        if (id16 == null || id16.length != ID_BYTES) {
            throw new IllegalArgumentException("Identifiant de 16 octets requis");
        }
        return id16;
    }

    // ---------------------------------------------------------------------------------------------- fingerprint (K_F)

    /** Calcule l'engagement destinataire fCommit sur 128 bits (HMAC-SHA-256 tronqué sous K_F). */
    public byte[] computeFCommit(int kid, byte[] recipientData) {
        return Hmac.fCommit128(KeyDerivation.kF(keyProvider, kid), recipientData);
    }

    /**
     * PRF HMAC-SHA-256 sous la clé K_F du kid (axe fingerprinting). K_F est dérivée une seule fois et reste
     * encapsulée dans la fonction retournée : l'appelant n'obtient jamais les octets de la clé.
     */
    public UnaryOperator<byte[]> kfHmac(int kid) {
        final byte[] kF = KeyDerivation.kF(keyProvider, kid);
        return message -> Hmac.compute(kF, message);
    }

    /**
     * Pseudonyme de 16 octets : {@code HMAC-SHA-256(HKDF(K_uid, "MIT-UID-v1" ‖ 0x00 ‖ contexte), valeur)}, tronqué. Même
     * valeur dans le même contexte (un protocole de recherche) et sous le même kid : même pseudonyme. Entre deux
     * contextes, aucun rapprochement n'est possible ; sans la KEK, la valeur d'origine ne se retrouve pas.
     */
    public byte[] pseudonym(int kid, byte[] context16, String value) {
        byte[] key = KeyDerivation.subKey(KeyDerivation.kUid(keyProvider, kid), KeyDerivation.UID_SUBKEY, context16)
                .getEncoded();
        try {
            return Arrays.copyOf(Hmac.compute(key, value.getBytes(StandardCharsets.UTF_8)), ID_BYTES);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** Résultat d'une signature JSON versionnée par kid. */
    public record SignedPayload(int kid, byte[] canonicalBytes, byte[] signature) {}
}
