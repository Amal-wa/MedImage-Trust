package tn.medimagetrust.iam.throttle;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Compteurs de ralentissement <b>en base</b>, partagés par toutes les instances d'iam : par adresse IP, et par
 * identifiant de connexion inconnu (un compte inexistant suit le même chemin et les mêmes attentes qu'un compte
 * existant). Les compteurs d'un compte existant sont dans sa ligne ({@code IamStore#takeAttempt}). Même règle partout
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
        /** Identifiant de connexion sans compte, code d'activation, ou confirmation d'un second facteur ({@code mfa/…}). */
        LOGIN,
        /** Identifiant essayé dans un établissement, qu'il existe ou non : clé des alertes seulement, aucun ralentissement. */
        ACCOUNT
    }

    /**
     * Refus de connexion, pour les alertes et la place au journal.
     *
     * @param tenant  établissement déclaré, tel que reçu, ou null
     * @param login   identifiant essayé, tel que reçu ; jamais écrit, seulement condensé
     * @param account {@code sub} du compte s'il est connu, ou null
     * @param origin  adresse du client ; jamais écrite, seulement son pseudonyme
     * @param counted faux si rien n'a été vérifié (origine ralentie, requête illisible) : aucun essai à compter
     */
    record Refusal(String tenant, String login, String account, String origin, boolean counted) {
        /** Ni l'identifiant ni l'adresse. */
        @Override
        public String toString() {
            return "Refusal";
        }
    }

    /** Attente restante pour la clé, ou vide. */
    Optional<Duration> waitRemaining(Scope scope, String key, Instant now);

    /** Enregistre un échec (lecture, calcul et écriture dans une seule transaction, ligne verrouillée). */
    void failure(Scope scope, String key, Instant now);

    /**
     * Prend un essai <b>avant</b> toute vérification : si aucune attente n'est en cours, il est compté comme un échec, dans la
     * même transaction, ligne verrouillée. Même règle que {@code IamStore#takeAttempt} pour un compte.
     *
     * @return faux si la clé doit attendre : l'essai est refusé
     */
    boolean takeAttempt(Scope scope, String key, Instant now);

    /** Enregistre un succès : le compteur est remis à zéro. */
    void success(Scope scope, String key);

    /**
     * Compte un refus et lève les alertes dues ({@code common.audit.AlertPolicy}) : même travail pour toute cause de refus,
     * que l'établissement et le compte existent ou non.
     *
     * @return vrai si le refus s'écrit un par un au journal ; faux s'il sera résumé avec d'autres
     */
    boolean refused(Refusal refusal, Instant now);

    /**
     * Connexion réussie : alerte si elle suit une série de refus, sur ce compte ou depuis cette origine ; puis la série du
     * compte repart de zéro.
     *
     * @throws RuntimeException alerte impossible à écrire : la connexion n'est pas accordée
     */
    void succeeded(UUID tenant, String login, String account, String origin, Instant now);

    /**
     * Pseudonyme d'une valeur pour les journaux : début (16 chiffres hexadécimaux) du même HMAC que la clé des
     * compteurs ; jamais la valeur en clair. Même valeur, même pseudonyme : on suit une adresse sans la connaître.
     */
    String pseudonym(Scope scope, String value);
}
