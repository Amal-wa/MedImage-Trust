package tn.medimagetrust.iam.store.data;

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

    @Query("update Account set totpPendingEnc = :sealed where id = :id")
    int setPendingTotp(UUID id, byte[] sealed);

    @Query("update Account set totpSecretEnc = :active, totpPendingEnc = null, totpConfirmed = true, "
            + "totpLastStep = :step where id = :id and totpPendingEnc = :expected")
    int activatePendingTotp(UUID id, byte[] expected, byte[] active, long step);

    @Query("update Account set disabled = :disabled where id = :id")
    int setDisabled(UUID id, boolean disabled);

    /** Nouveau secret TOTP en attente de confirmation (première connexion) ; enrôlement en cours abandonné. */
    @Query("update Account set totpSecretEnc = :sealed, totpConfirmed = false, totpPendingEnc = null where id = :id")
    int resetSecondFactor(UUID id, byte[] sealed);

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
