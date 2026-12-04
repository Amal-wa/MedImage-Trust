package tn.medimagetrust.iam.store.data;

import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Dépôt Jakarta Data d'iam (comptes, codes d'autorisation, jetons de rafraîchissement, codes de secours) ;
 * implémentation générée par {@code hibernate-processor} ({@code IamRepository_}).
 *
 * <p>Requêtes JDQL paramétrées. Les mises à jour qui protègent contre le rejeu sont des {@code update … where}
 * conditionnels : la ligne est verrouillée par la première transaction, la seconde réévalue la condition après elle et
 * ne modifie rien (nombre de lignes 0). Aucune requête ne modifie une entité entière : chaque {@code update} ne touche
 * que les colonnes ouvertes au rôle {@code iam_app}.</p>
 */
@Repository(dataStore = "iam")
public interface IamRepository {

    /** Méthode d'accès à la ressource (Jakarta Data 1.0) : non utilisée ici, gardée pour les besoins hors JDQL. */
    StatelessSession session();

    // ----------------------------------------------------------------- comptes

    @Find
    Optional<AccountEntity> accountByLogin(String login);

    @Find
    Optional<AccountEntity> account(UUID id);

    @Insert
    void insert(AccountEntity account);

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

    // ----------------------------------------------------------------- codes d'autorisation

    @Insert
    void insert(AuthCodeEntity code);

    @Find
    Optional<AuthCodeEntity> authCode(byte[] codeHash);

    @Query("update AuthCode set usedAt = :now where codeHash = :hash and usedAt is null")
    int markCodeUsed(byte[] hash, Instant now);

    @Query("update AuthCode set familyId = :family, accessJti = :jti, accessExp = :exp where codeHash = :hash")
    int recordCodeIssue(byte[] hash, UUID family, String jti, Instant exp);

    @Query("from AuthCode where familyId = :family and accessJti is not null")
    List<AuthCodeEntity> codesIssuingAccess(UUID family);

    // ----------------------------------------------------------------- jetons de rafraîchissement

    @Insert
    void insert(RefreshTokenEntity token);

    @Find
    Optional<RefreshTokenEntity> refreshToken(byte[] tokenHash);

    @Query("update RefreshToken set usedAt = :now where tokenHash = :hash and usedAt is null and revokedAt is null")
    int markRefreshUsed(byte[] hash, Instant now);

    @Query("update RefreshToken set revokedAt = :now where familyId = :family and revokedAt is null")
    int revokeFamily(UUID family, Instant now);

    @Query("from RefreshToken where familyId = :family and accessJti is not null")
    List<RefreshTokenEntity> refreshTokensIssuingAccess(UUID family);

    @Query("update RefreshToken set accessJti = :jti, accessExp = :exp where tokenHash = :hash")
    int recordRefreshAccess(byte[] hash, String jti, Instant exp);

    // ----------------------------------------------------------------- codes de secours

    @Query("update RecoveryCode set usedAt = :now where accountId = :account and usedAt is null")
    int invalidateRecoveryCodes(UUID account, Instant now);

    @Insert
    void insertAll(List<RecoveryCodeEntity> codes);

    @Query("from RecoveryCode where accountId = :account and usedAt is null order by id")
    List<RecoveryCodeEntity> unusedRecoveryCodes(UUID account);

    @Query("update RecoveryCode set usedAt = :now where id = :id and usedAt is null")
    int useRecoveryCode(long id, Instant now);
}
