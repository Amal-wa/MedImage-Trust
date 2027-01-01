package tn.medimagetrust.iam.store.data;

import tn.medimagetrust.common.audit.AlertPolicy;

import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.LockMode;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Dépôt Jakarta Data d'iam (comptes, compteurs de ralentissement, codes de secours, purge) ; implémentation générée
 * par {@code hibernate-processor} ({@code IamRepository_}). Aucun code d'autorisation ni jeton de rafraîchissement
 * n'est stocké (jetons sans état).
 *
 * <p>Requêtes JDQL paramétrées. Les mises à jour qui protègent contre le rejeu sont des {@code update … where}
 * conditionnels : la ligne est verrouillée par la première transaction, la seconde réévalue la condition après elle et
 * ne modifie rien (nombre de lignes 0). Aucune requête ne modifie une entité entière : chaque {@code update} ne touche
 * que les colonnes ouvertes au rôle {@code iam_app}.</p>
 */
@Repository(dataStore = "iam")
public interface IamRepository {

    /**
     * Méthode d'accès à la ressource (Jakarta Data 1.0), pour ce que JDQL ne sait pas exprimer : verrou de ligne
     * ({@link #lockedAccount}, {@link #lockedThrottle}), {@code insert … on conflict}, appel de la fonction de purge.
     */
    StatelessSession session();

    // ----------------------------------------------------------------- tenants (registre, sans colonne de tenant)

    @Find
    Optional<TenantEntity> tenant(UUID id);

    @Find
    Optional<TenantEntity> tenantNamed(String name);

    @Insert
    void insert(TenantEntity tenant);

    // ----------------------------------------------------------------- comptes

    @Find
    Optional<AccountEntity> accountByLogin(String login);

    @Find
    Optional<AccountEntity> account(UUID id);

    @Insert
    void insert(AccountEntity account);

    /** Ligne du compte verrouillée jusqu'à la fin de la transaction ({@code select … for no key update}). */
    default Optional<AccountEntity> lockedAccount(UUID id) {
        return Optional.ofNullable(session().get(AccountEntity.class, id, LockMode.PESSIMISTIC_WRITE));
    }

    @Query("update Account set failedCount = :failedCount, failureWindowStart = :windowStart, "
            + "lockoutLevel = :lockoutLevel, lockedUntil = :lockedUntil where id = :id")
    int saveThrottle(UUID id, int failedCount, Instant windowStart, int lockoutLevel, Instant lockedUntil);

    @Query("update Account set passwordPhc = :phc where id = :id")
    int updatePassword(UUID id, String phc);

    @Query("update Account set totpLastStep = :step where id = :id and totpConfirmed = true and totpLastStep < :step")
    int advanceTotpStep(UUID id, long step);

    @Query("update Account set totpConfirmed = true, totpLastStep = :step where id = :id and totpConfirmed = false "
            + "and totpSecretEnc is not null and totpLastStep < :step")
    int confirmTotp(UUID id, long step);

    /** Un compte dont le second facteur a été retiré n'enrôle que par un code d'activation, jamais par une session. */
    @Query("update Account set totpPendingEnc = :sealed where id = :id")
    int setPendingTotp(UUID id, byte[] sealed);

    @Query("update Account set totpSecretEnc = :active, totpPendingEnc = null, totpConfirmed = true, "
            + "totpLastStep = :step where id = :id and totpPendingEnc = :expected and totpSecretEnc is not null "
            + "and totpLastStep < :step")
    int activatePendingTotp(UUID id, byte[] expected, byte[] active, long step);

    @Query("update Account set disabled = :disabled where id = :id")
    int setDisabled(UUID id, boolean disabled);

    /** Nouveau secret TOTP en attente de confirmation (première connexion) ; enrôlement en cours abandonné. */
    @Query("update Account set totpSecretEnc = :sealed, totpConfirmed = false, totpPendingEnc = null where id = :id")
    int resetSecondFactor(UUID id, byte[] sealed);

    @Query("update Account set sessionsFrom = :now where id = :id")
    int closeSessions(UUID id, Instant now);

    // ----------------------------------------------------------------- comptes gérés par l'API, activation

    /** Page de comptes, par identifiant ; les comptes de service ne se gèrent pas ici. {@code function} : WildFly refuse toute fonction hors norme. */
    default List<AccountEntity> accountsAfter(String login, int limit) {
        return session().createSelectionQuery("select a from Account a where a.login > :login "
                        + "and concat(',', function('array_to_string', a.roles, ','), ',') not like '%,service,%' "
                        + "order by a.login", AccountEntity.class)
                .setParameter("login", login)
                .setMaxResults(limit)
                .getResultList();
    }

    /**
     * Compte sans mot de passe, par ses seules colonnes ouvertes à {@code iam_account_manager} ; 0 si l'identifiant est pris.
     */
    default int insertPending(UUID tenant, UUID id, String login, String[] roles, String etab) {
        return session().createNativeMutationQuery("INSERT INTO account (id, tenant_id, login, roles, etab) "
                        + "VALUES (:id, :tenant, :login, string_to_array(:roles, ','), :etab) "
                        + "ON CONFLICT (tenant_id, login) DO NOTHING")
                .setParameter("id", id)
                .setParameter("tenant", tenant)
                .setParameter("login", login)
                .setParameter("roles", String.join(",", roles))
                .setParameter("etab", etab)
                .executeUpdate();
    }

    @Query("update Account set roles = :roles, disabled = :disabled where id = :id")
    int setAccess(UUID id, String[] roles, boolean disabled);

    @Query("update Account set totpSecretEnc = null, totpConfirmed = false, totpPendingEnc = null where id = :id")
    int removeSecondFactor(UUID id);

    /**
     * Mot de passe et second facteur retirés par la fonction {@code iam_forget_password} (SECURITY DEFINER) :
     * {@code iam_account_manager} n'a aucun droit d'écrire un mot de passe.
     */
    default boolean forgetPassword(UUID id) {
        return session().createNativeQuery("SELECT iam_forget_password(:id)", Boolean.class).setParameter("id", id)
                .getSingleResult();
    }

    @Query("update Account set totpSecretEnc = :active, totpPendingEnc = null, totpConfirmed = true, "
            + "totpLastStep = :step, passwordPhc = :phc where id = :id")
    int activate(UUID id, byte[] active, long step, String phc);

    @Insert
    void insert(AccountActivationEntity activation);

    @Query("from AccountActivation where accountId in :accounts and closedAt is null")
    List<AccountActivationEntity> openActivations(List<UUID> accounts);

    @Query("update AccountActivation set closedAt = :now where accountId = :account and closedAt is null")
    int closeActivations(UUID account, Instant now);

    @Query("update AccountActivation set closedAt = :now where id = :id and closedAt is null and expiresAt > :now")
    int useActivation(UUID id, Instant now);

    // ----------------------------------------------------------------- codes de secours

    @Query("update RecoveryCode set usedAt = :now where accountId = :account and usedAt is null")
    int invalidateRecoveryCodes(UUID account, Instant now);

    @Insert
    void insertAll(List<RecoveryCodeEntity> codes);

    @Query("from RecoveryCode where accountId = :account and usedAt is null order by id")
    List<RecoveryCodeEntity> unusedRecoveryCodes(UUID account);

    @Query("update RecoveryCode set usedAt = :now where id = :id and usedAt is null")
    int useRecoveryCode(long id, Instant now);

    // ----------------------------------------------------------------- ralentissement par adresse et identifiant

    /**
     * Crée la ligne du compteur si elle n'existe pas ({@code insert … on conflict do nothing}, valeurs liées), dans le
     * tenant donné (celui de la session : la sécurité au niveau des lignes refuse tout autre).
     */
    default void createThrottleIfAbsent(UUID tenant, byte[] keyHash, String scope) {
        session().createNativeMutationQuery("INSERT INTO login_throttle (tenant_id, key_hash, scope, failed_count, "
                        + "lockout_level) VALUES (:tenant, :key, :scope, 0, 0) ON CONFLICT DO NOTHING")
                .setParameter("tenant", tenant)
                .setParameter("key", keyHash)
                .setParameter("scope", scope)
                .executeUpdate();
    }

    /** Ligne du compteur verrouillée jusqu'à la fin de la transaction. */
    default Optional<LoginThrottleEntity> lockedThrottle(byte[] keyHash) {
        return Optional.ofNullable(session().get(LoginThrottleEntity.class, keyHash, LockMode.PESSIMISTIC_WRITE));
    }

    @Find
    Optional<LoginThrottleEntity> throttle(byte[] keyHash);

    @Query("update LoginThrottle set failedCount = :failedCount, windowStart = :windowStart, "
            + "lockoutLevel = :lockoutLevel, lockedUntil = :lockedUntil where keyHash = :keyHash")
    int saveThrottle(byte[] keyHash, int failedCount, Instant windowStart, int lockoutLevel, Instant lockedUntil);

    // ----------------------------------------------------------------- alertes sur les connexions (V16)

    /** {@code login_refused} : compteurs, alertes et place au journal, en une seule fonction de la base. */
    default boolean loginRefused(UUID declared, byte[] account, byte[] origin, String subject, String originName,
                                 boolean counted, String corr, Instant now) {
        return session().createNativeQuery("SELECT login_refused(:declared, :account, :origin, :subject, :originName, :counted, "
                        + ":failures, make_interval(secs => :failuresWindow), :many, make_interval(secs => :window), "
                        + ":accounts, :cap, :author, :chain, make_interval(secs => :auditWindow), :corr, :now)", Boolean.class)
                .setParameter("declared", declared).setParameter("account", account).setParameter("origin", origin)
                .setParameter("subject", subject).setParameter("originName", originName).setParameter("counted", counted)
                .setParameter("failures", AlertPolicy.ACCOUNT_FAILURES)
                .setParameter("failuresWindow", (double) AlertPolicy.ACCOUNT_FAILURES_WINDOW.toSeconds())
                .setParameter("many", AlertPolicy.ACCOUNT_FAILURES_SLOW)
                .setParameter("window", (double) AlertPolicy.WATCH_WINDOW.toSeconds())
                .setParameter("accounts", AlertPolicy.ORIGIN_ACCOUNTS).setParameter("cap", AlertPolicy.ALERTS_PER_RULE)
                .setParameter("author", AlertPolicy.REFUSALS_PER_AUTHOR)
                .setParameter("chain", AlertPolicy.REFUSALS_PER_CHAIN)
                .setParameter("auditWindow", (double) AlertPolicy.REFUSALS_WINDOW.toSeconds())
                .setParameter("corr", corr).setParameter("now", now).getSingleResult();
    }

    /** {@code login_succeeded}, dans le tenant de la session : alerte si la réussite suit une série de refus. */
    default void loginSucceeded(byte[] account, byte[] origin, String subject, String corr, Instant now) {
        session().createNativeQuery("SELECT 1 FROM (SELECT login_succeeded(:account, :origin, :subject, :failures, :accounts, "
                        + "make_interval(secs => :window), :corr, :now)) AS alerte", Integer.class)
                .setParameter("account", account).setParameter("origin", origin).setParameter("subject", subject)
                .setParameter("failures", AlertPolicy.FAILURES_BEFORE_SUCCESS)
                .setParameter("accounts", AlertPolicy.ORIGIN_ACCOUNTS)
                .setParameter("window", (double) AlertPolicy.WATCH_WINDOW.toSeconds())
                .setParameter("corr", corr).setParameter("now", now).getSingleResult();
    }

    /** Établissements et plateforme : chacun a ses compteurs et sa chaîne. */
    default List<UUID> tenants() {
        return session().createNativeQuery("SELECT id FROM tenant ORDER BY id", UUID.class).getResultList();
    }

    /** {@code security_watch_sweep}, dans le tenant de la session : refus non écrits résumés, compteurs inactifs retirés. */
    default long sweepWatch(Instant now) {
        return session().createNativeQuery("SELECT security_watch_sweep(make_interval(secs => :idle), :now)", Long.class)
                .setParameter("idle", (double) AlertPolicy.WATCH_WINDOW.toSeconds()).setParameter("now", now)
                .getSingleResult();
    }

    // ----------------------------------------------------------------- purge

    /**
     * Purge des entrées expirées ({@code revoked_token}, {@code login_throttle}) par la fonction
     * {@code iam_purge_expired} (SECURITY DEFINER : {@code iam_app} n'a aucun droit DELETE), qui parcourt tous les
     * tenants et rétablit ensuite le tenant de la session.
     *
     * @return nombre d'entrées supprimées
     */
    default long purgeExpired() {
        Long n = session().createNativeQuery("SELECT iam_purge_expired()", Long.class).getSingleResult();
        return n.longValue();
    }
}
