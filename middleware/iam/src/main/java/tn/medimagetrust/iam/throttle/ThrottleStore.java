package tn.medimagetrust.iam.throttle;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Compteurs de ralentissement <b>en base</b>, partagés par toutes les instances d'iam : par adresse IP, et par
 * identifiant de connexion inconnu (un compte inexistant suit le même chemin et les mêmes attentes qu'un compte
 * existant). Les compteurs d'un compte existant sont dans sa ligne ({@code IamStore#recordFailure}). Même règle partout
 * ({@link ThrottlePolicy}).
 *
 * <p>Implémentation de production : {@code iam.store.data.RepositoryThrottleStore} (table {@code login_throttle},
 * clé = SHA-256 de la portée et de la valeur : ni adresse ni identifiant en clair). Chaque échec est enregistré
 * <b>atomiquement</b> (verrou de ligne) : deux échecs simultanés, sur une instance ou sur deux, comptent pour deux.
 * Base injoignable : exception, la connexion est refusée (échec fermé).</p>
 */
public interface ThrottleStore {

    /** Portée d'un compteur. */
    enum Scope {
        /** Adresse IP du client ({@link ClientAddress}). */
        IP,
        /** Identifiant de connexion qui ne correspond à aucun compte (condensat de l'identifiant). */
        LOGIN
    }

    /** Attente restante pour la clé, ou vide. */
    Optional<Duration> waitRemaining(Scope scope, String key, Instant now);

    /** Enregistre un échec (lecture, calcul et écriture dans une seule transaction, ligne verrouillée). */
    void failure(Scope scope, String key, Instant now);

    /** Enregistre un succès : le compteur est remis à zéro. */
    void success(Scope scope, String key);

    /**
     * Pseudonyme d'une valeur pour les journaux : début (16 chiffres hexadécimaux) du même HMAC que la clé des
     * compteurs ; jamais la valeur en clair. Même valeur, même pseudonyme : on suit une adresse sans la connaître.
     */
    String pseudonym(Scope scope, String value);
}
