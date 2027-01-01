package tn.medimagetrust.iam.store;

import tn.medimagetrust.iam.account.Activation;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Accès aux données d'iam (schéma {@code iam/db/migration/V3__iam.sql}). Implémentation de production :
 * {@code iam.store.data.RepositoryIamStore} (dépôt Jakarta Data) ; implémentation en mémoire : sources de test seulement.
 *
 * <p>Toute erreur d'accès lève une exception non vérifiée : l'appelant refuse l'opération (échec fermé). Les mises à
 * jour qui protègent contre le rejeu (pas TOTP, code de secours) sont conditionnelles et atomiques : deux requêtes
 * simultanées ne peuvent pas utiliser deux fois la même valeur. Les codes d'autorisation et les jetons de
 * rafraîchissement ne sont <b>pas</b> stockés (jetons sans état, {@code iam.oauth.GrantTokens}).</p>
 *
 * <p><b>Multi-tenant.</b> Chaque opération sur un compte ou un code de secours porte le tenant
 * ({@code iam/db/migration/V5__iam_multi_tenant.sql}) : il vient du tenant choisi à la connexion, puis du {@code tid} d'un
 * code, d'un jeton de rafraîchissement ou d'un jeton d'accès vérifié, jamais d'une autre donnée du client. Le
 * magasin de production ouvre chaque transaction dans ce tenant (partitionnement Hibernate {@code @TenantId}, et
 * sécurité au niveau des lignes de PostgreSQL) : un compte d'un autre tenant est introuvable.</p>
 */
public interface IamStore {

    // ----------------------------------------------------------------- tenants

    /**
     * Tenant du registre.
     *
     * @param id     identifiant
     * @param name   nom
     * @param active vrai si le statut est {@code active} (seul statut qui permet de se connecter)
     */
    record TenantInfo(UUID id, String name, boolean active) {
    }

    /** Tenant du registre, ou vide s'il n'existe pas. */
    Optional<TenantInfo> findTenant(UUID id);

    /**
     * Tenant du registre portant ce nom (unique, contrainte SQL), ou vide. Outil d'administration seulement : refus
     * propre d'un {@code --create-tenant} dont le nom existe déjà.
     */
    Optional<TenantInfo> findTenantByName(String name);

    /** Création d'un tenant actif (outil d'administration seulement). */
    void createTenant(UUID id, String name);

    // ----------------------------------------------------------------- comptes

    Optional<Account> findAccountByLogin(UUID tenant, String login);

    Optional<Account> findAccount(UUID tenant, UUID id);

    /**
     * Création (outil d'administration seulement : le rôle SQL d'iam n'a pas le droit INSERT sur account), dans le
     * tenant {@link Account#tenant()}.
     */
    void createAccount(Account account);

    /** Remplace l'état de ralentissement du compte (remise à zéro après un succès). */
    void saveThrottle(UUID tenant, UUID id, ThrottlePolicy.State state);

    /**
     * Désactive ({@code true}) ou réactive un compte ; faux si le compte n'existe pas dans ce tenant. Désactivé, ses
     * sessions ouvertes avant {@code now} ne seront plus prolongées, même après une réactivation.
     */
    boolean setDisabled(UUID tenant, UUID id, boolean disabled, Instant now);

    /**
     * Nouveau second facteur : secret TOTP {@code sealedSecret} non confirmé (la prochaine connexion exige un code
     * TOTP juste), enrôlement en cours abandonné, anciens codes de secours invalidés et remplacés par
     * {@code recoveryPhcs}, code d'activation ouvert annulé, sessions ouvertes avant {@code now} fermées, en une
     * transaction. Faux si le compte n'existe pas dans ce tenant.
     */
    boolean resetSecondFactor(UUID tenant, UUID id, byte[] sealedSecret, List<String> recoveryPhcs, Instant now);

    /**
     * Prend un essai de mot de passe ou de second facteur, <b>avant</b> toute vérification : la ligne du compte est verrouillée,
     * l'état relu et, si aucune attente n'est en cours, l'essai est compté comme un échec
     * ({@link ThrottlePolicy#onFailure}) dans la même transaction. Une réussite remet ensuite tout à zéro
     * ({@link #saveThrottle}). Des essais simultanés, sur une instance ou sur deux, ne dépassent donc jamais la limite.
     *
     * @return faux si le compte doit attendre, ou s'il n'existe pas : l'essai est refusé, quel que soit le mot de passe
     */
    boolean takeAttempt(UUID tenant, UUID id, Instant now);

    void updatePassword(UUID tenant, UUID id, String phc);

    /** Enregistre le pas TOTP accepté, seulement s'il est postérieur au dernier ; faux sinon (rejeu). */
    boolean advanceTotpStep(UUID tenant, UUID id, long step);

    /** Première connexion : confirme le TOTP créé avec le compte, avec le pas accepté ; faux si rejeu. */
    boolean confirmTotp(UUID tenant, UUID id, long step);

    /** Enrôlement : secret en attente (chiffré). */
    void setPendingTotp(UUID tenant, UUID id, byte[] sealed);

    /** Confirmation de l'enrôlement : le secret en attente devient le secret actif ; faux si l'attente a changé. */
    boolean activatePendingTotp(UUID tenant, UUID id, byte[] expectedPending, byte[] sealedForActive, long step);

    // ----------------------------------------------------------------- comptes gérés par l'API, activation

    /**
     * Comptes de personnes du tenant (ni compte de service), par identifiant de connexion.
     *
     * @param after identifiant de connexion du dernier compte déjà lu ; vide pour la première page
     */
    List<Account> listAccounts(UUID tenant, String after, int limit);

    /** Codes d'activation ouverts (échus compris) de ces comptes. */
    List<Activation> openActivations(UUID tenant, List<UUID> accounts);

    /**
     * Compte sans mot de passe ni second facteur, et son code d'activation, en une transaction. Faux si l'identifiant de
     * connexion est déjà pris dans ce tenant : rien n'est créé.
     */
    boolean createPendingAccount(UUID tenant, String login, List<String> roles, String etab, Activation activation);

    /**
     * Change les rôles et l'état d'un compte, seulement s'ils sont encore ceux de {@code expected} ; sinon faux, et rien
     * n'est changé. Compte désactivé : ses sessions ouvertes avant {@code now} ne seront plus prolongées.
     */
    boolean updateAccess(Account expected, List<String> roles, boolean disabled, Instant now);

    /** Ce qu'un nouveau code d'activation retire au compte, en plus de fermer l'ancien code. */
    enum Reset {
        /** Rien : le compte attend déjà son activation. */
        NONE,
        /** Second facteur et codes de secours d'un compte activé ; le mot de passe est gardé. */
        SECOND_FACTOR,
        /** Mot de passe, second facteur et codes de secours d'un compte qui a un mot de passe. */
        PASSWORD
    }

    /**
     * Nouveau code d'activation d'un compte, en une transaction ; l'ancien code ouvert est fermé. Sauf {@link Reset#NONE}, les
     * sessions ouvertes sont fermées. Faux si le compte est désactivé ou si son état ne permet pas {@code reset} : rien n'est
     * changé. Le compte garde son identifiant, son unité, ses rôles et son historique.
     */
    boolean issueActivation(UUID tenant, Activation activation, Reset reset);

    /**
     * Fin de l'activation, en une transaction : code fermé, second facteur en attente {@code expectedPending} confirmé au
     * pas {@code step}, codes de secours posés, mot de passe {@code passwordPhc} posé s'il n'est pas nul. Faux si le code
     * est déjà fermé ou échu, si le compte est désactivé ou si l'attente a changé : rien n'est changé.
     */
    boolean completeActivation(UUID tenant, Activation activation, byte[] expectedPending, long step,
                               String passwordPhc, List<String> recoveryPhcs, Instant now);

    // ----------------------------------------------------------------- codes de secours

    /** Code de secours stocké. */
    record StoredRecoveryCode(long id, String phc) {
    }

    /** Remplace les codes de secours : les anciens sont marqués utilisés, les nouveaux insérés. */
    void replaceRecoveryCodes(UUID tenant, UUID accountId, List<String> phcs, Instant now);

    /**
     * Premiers codes de secours d'un compte neuf : insertion seule. C'est l'appel de l'outil d'administration, dont le
     * rôle ({@code iam_admin}) a le droit {@code INSERT} sur {@code recovery_code}, pas {@code UPDATE} : il n'y a aucun
     * ancien code à invalider.
     */
    void createRecoveryCodes(UUID tenant, UUID accountId, List<String> phcs);

    List<StoredRecoveryCode> unusedRecoveryCodes(UUID tenant, UUID accountId);

    /** Marque le code utilisé s'il ne l'était pas (atomique) ; faux si déjà utilisé. */
    boolean useRecoveryCode(UUID tenant, long id, Instant now);
}
