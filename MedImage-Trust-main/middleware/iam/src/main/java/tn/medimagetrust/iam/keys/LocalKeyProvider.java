package tn.medimagetrust.iam.keys;

import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Clés symétriques de 256 bits des jetons {@code v4.local} d'iam (code d'autorisation, jeton de rafraîchissement),
 * identifiées par leur PASERK {@code k4.lid}. Même magasin et même rotation que les clés de signature
 * ({@link LocalKeySchedule}) : aucune clé n'est en base ni dans le dépôt.
 *
 * <p>Toutes les instances d'iam lisent le même magasin : un jeton chiffré par l'une se déchiffre sur l'autre.</p>
 *
 * <p><b>Échec fermé.</b> Aucune clé courante ou magasin illisible : {@link IllegalStateException}, et l'émission du
 * code ou du jeton est refusée ; clé inconnue ou retirée : le jeton présenté est refusé.</p>
 */
public interface LocalKeyProvider {

    /** Clé symétrique et son identifiant PASERK {@code k4.lid}. La clé n'est jamais imprimée. */
    record LocalKey(String localKeyId, byte[] key) {
        public LocalKey {
            Objects.requireNonNull(localKeyId, "localKeyId");
            key = Objects.requireNonNull(key, "key").clone();
        }

        @Override
        public byte[] key() {
            return key.clone();
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof LocalKey k && localKeyId.equals(k.localKeyId) && Arrays.equals(key, k.key);
        }

        @Override
        public int hashCode() {
            return localKeyId.hashCode();
        }

        @Override
        public String toString() {
            return "LocalKey[" + localKeyId + ", clé masquée]";
        }
    }

    /** Clé qui chiffre à l'instant donné. */
    LocalKey currentLocal(Instant now);

    /** Clé acceptée au déchiffrement d'identifiant {@code localKeyId}, ou vide (inconnue ou retirée). */
    Optional<LocalKey> findLocal(String localKeyId, Instant now);
}
