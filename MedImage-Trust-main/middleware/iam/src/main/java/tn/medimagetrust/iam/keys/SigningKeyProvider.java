package tn.medimagetrust.iam.keys;

import javax.crypto.SecretKey;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Clés d'iam : clé privée Ed25519 courante qui signe les jetons d'accès, clés publiques publiées dans
 * {@code /.well-known/jwks.json}, clé AES-256 du secret TOTP et clé HMAC des compteurs de ralentissement. Aucune clé n'est jamais en base ni dans le dépôt.
 *
 * <p>Implémentation de production : {@link KeyStoreSigningKeyProvider} (PKCS#12 géré par Elytron). Implémentation de
 * test : dans {@code src/test} seulement.</p>
 *
 * <p><b>Échec fermé.</b> Aucune clé courante, magasin illisible ou clé AES absente : {@link IllegalStateException},
 * et l'opération (émission d'un jeton, connexion) est refusée.</p>
 */
public interface SigningKeyProvider {

    /** Clé de signature courante et son identifiant PASERK {@code k4.pid}. La clé n'est jamais imprimée. */
    record SigningKey(String paserkId, PrivateKey privateKey) {
        public SigningKey {
            Objects.requireNonNull(paserkId, "paserkId");
            Objects.requireNonNull(privateKey, "privateKey");
        }

        @Override
        public String toString() {
            return "SigningKey[" + paserkId + ", clé privée masquée]";
        }
    }

    /** Clé courante à l'instant donné. */
    SigningKey current(Instant now);

    /** Clés publiques publiées à l'instant donné : courante, suivante annoncée, précédentes encore valides. */
    List<PublicKey> published(Instant now);

    /** Clé publique publiée d'identifiant {@code paserkId}, ou vide (clé retirée ou inconnue : jeton refusé). */
    default Optional<PublicKey> find(String paserkId, Instant now) {
        if (paserkId == null) {
            return Optional.empty();
        }
        return published(now).stream()
                .filter(k -> paserkId.equals(tn.medimagetrust.common.token.Paserk.k4Pid(k)))
                .findFirst();
    }

    /** Clé AES-256 du secret TOTP. */
    SecretKey totpKey();

    /**
     * Clé HMAC-SHA256 de 256 bits des compteurs de ralentissement : l'adresse IP et l'identifiant inconnu ne sont
     * jamais écrits en base, seulement {@code HMAC(clé, "<portée>:<valeur>")}. Sans la clé, une valeur ne se retrouve
     * pas en parcourant l'espace des adresses.
     */
    SecretKey throttleKey();
}
