package tn.medimagetrust.iam.store;

import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Accès aux données d'iam (schéma {@code iam/db/001_iam.sql}). Implémentation de production :
 * {@code iam.store.data.RepositoryIamStore} (dépôt Jakarta Data) ; implémentation en mémoire : sources de test seulement.
 *
 * <p>Toute erreur d'accès lève une exception non vérifiée : l'appelant refuse l'opération (échec fermé). Les mises à
 * jour qui protègent contre le rejeu (pas TOTP, code de secours) sont conditionnelles et atomiques : deux requêtes
 * simultanées ne peuvent pas utiliser deux fois la même valeur. Les codes d'autorisation et les jetons de
 * rafraîchissement ne sont <b>pas</b> stockés (jetons sans état, {@code iam.oauth.GrantTokens}).</p>
 */
public interface IamStore {

    // ----------------------------------------------------------------- comptes

    Optional<Account> findAccountByLogin(String login);

    Optional<Account> findAccount(UUID id);

    /** Création (outil d'administration seulement : le rôle SQL d'iam n'a pas le droit INSERT sur account). */
    void createAccount(Account account);

    /** Remplace l'état de ralentissement du compte (remise à zéro après un succès). */
    void saveThrottle(UUID id, ThrottlePolicy.State state);

    /**
     * Enregistre un échec de connexion du compte, atomiquement : la ligne est verrouillée, l'état relu, le nouvel état
     * calculé ({@link ThrottlePolicy#onFailure}) et écrit dans la même transaction. Deux échecs simultanés, sur une
     * instance ou sur deux, comptent pour deux.
     *
     * @return l'état écrit (vide si le compte n'existe pas)
     */
    Optional<ThrottlePolicy.State> recordFailure(UUID id, Instant now);

    void updatePassword(UUID id, String phc);

    /** Enregistre le pas TOTP accepté, seulement s'il est postérieur au dernier ; faux sinon (rejeu). */
    boolean advanceTotpStep(UUID id, long step);

    /** Première connexion : confirme le TOTP créé avec le compte, avec le pas accepté ; faux si rejeu. */
    boolean confirmTotp(UUID id, long step);

    /** Enrôlement : secret en attente (chiffré). */
    void setPendingTotp(UUID id, byte[] sealed);

    /** Confirmation de l'enrôlement : le secret en attente devient le secret actif ; faux si l'attente a changé. */
    boolean activatePendingTotp(UUID id, byte[] expectedPending, byte[] sealedForActive, long step);

    // ----------------------------------------------------------------- codes de secours

    /** Code de secours stocké. */
    record StoredRecoveryCode(long id, String phc) {
    }

    /** Remplace les codes de secours : les anciens sont marqués utilisés, les nouveaux insérés. */
    void replaceRecoveryCodes(UUID accountId, List<String> phcs, Instant now);

    List<StoredRecoveryCode> unusedRecoveryCodes(UUID accountId);

    /** Marque le code utilisé s'il ne l'était pas (atomique) ; faux si déjà utilisé. */
    boolean useRecoveryCode(long id, Instant now);
}
