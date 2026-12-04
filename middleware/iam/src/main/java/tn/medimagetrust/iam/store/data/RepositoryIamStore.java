package tn.medimagetrust.iam.store.data;

import jakarta.persistence.EntityManagerFactory;
import org.hibernate.StatelessSession;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * {@link IamStore} sur PostgreSQL par le dépôt Jakarta Data {@link IamRepository} (implémentation générée
 * {@code IamRepository_}), une session et une transaction par opération ({@link DataSessions}).
 *
 * <p>Toute erreur (unité absente, base injoignable, contrainte SQL, droit refusé) devient {@link IamStoreException},
 * sans texte SQL ni valeur : l'appelant refuse l'opération (échec fermé). Les opérations anti-rejeu (pas TOTP, code
 * d'autorisation, jeton de rafraîchissement, code de secours) reposent sur un {@code update … where} conditionnel ;
 * la lecture qui suit, dans la même transaction, voit la ligne verrouillée par cette mise à jour.</p>
 */
public final class RepositoryIamStore implements IamStore {

    private final DataSessions sessions;

    /** Magasin sur l'unité de persistance donnée (obtenue à chaque usage : JNDI ou injection dans le serveur). */
    public RepositoryIamStore(Supplier<EntityManagerFactory> factory) {
        this.sessions = new DataSessions(Objects.requireNonNull(factory, "factory"));
    }

    /** Erreur d'accès aux données, sans détail. */
    public static final class IamStoreException extends RuntimeException {
        IamStoreException() {
            super("Base de données d'iam indisponible", null, false, false);
        }
    }

    private <T> T tx(Function<IamRepository, T> work) {
        try {
            return sessions.inTransaction((StatelessSession s) -> work.apply(new IamRepository_(s)));
        } catch (RuntimeException e) {
            throw new IamStoreException();
        }
    }

    // ----------------------------------------------------------------- comptes

    @Override
    public Optional<Account> findAccountByLogin(String login) {
        return tx(r -> r.accountByLogin(login).map(RepositoryIamStore::account));
    }

    @Override
    public Optional<Account> findAccount(UUID id) {
        return tx(r -> r.account(id).map(RepositoryIamStore::account));
    }

    @Override
    public void createAccount(Account a) {
        ThrottlePolicy.State s = a.throttle();
        AccountEntity e = new AccountEntity(a.id(), a.login(), a.passwordPhc(), a.totpSecretEnc(), a.totpConfirmed(),
                a.totpPendingEnc(), a.totpLastStep(), a.roles().toArray(String[]::new), a.etab(), s.failedCount(),
                s.windowStart(), s.lockoutLevel(), s.lockedUntil());
        tx(r -> {
            r.insert(e);
            return null;
        });
    }

    @Override
    public void saveThrottle(UUID id, ThrottlePolicy.State s) {
        tx(r -> r.saveThrottle(id, s.failedCount(), s.windowStart(), s.lockoutLevel(), s.lockedUntil()));
    }

    @Override
    public void updatePassword(UUID id, String phc) {
        tx(r -> r.updatePassword(id, phc));
    }

    @Override
    public boolean advanceTotpStep(UUID id, long step) {
        return tx(r -> r.advanceTotpStep(id, step)) == 1;
    }

    @Override
    public boolean confirmTotp(UUID id, long step) {
        return tx(r -> r.confirmTotp(id, step)) == 1;
    }

    @Override
    public void setPendingTotp(UUID id, byte[] sealed) {
        tx(r -> r.setPendingTotp(id, sealed));
    }

    @Override
    public boolean activatePendingTotp(UUID id, byte[] expectedPending, byte[] sealedForActive, long step) {
        return tx(r -> r.activatePendingTotp(id, expectedPending, sealedForActive, step)) == 1;
    }

    // ----------------------------------------------------------------- codes d'autorisation

    @Override
    public void insertAuthCode(AuthCode a) {
        AuthCodeEntity e = new AuthCodeEntity(a.codeHash(), a.accountId(), a.clientId(), a.redirectUri(),
                a.codeChallenge(), a.authTime(), a.amr().toArray(String[]::new), a.expiresAt());
        tx(r -> {
            r.insert(e);
            return null;
        });
    }

    @Override
    public CodeUse consumeAuthCode(byte[] codeHash, Instant now) {
        return tx(r -> {
            boolean fresh = r.markCodeUsed(codeHash, now) == 1;
            Optional<AuthCodeEntity> row = r.authCode(codeHash);
            if (row.isEmpty()) {
                return new CodeUse.Unknown();
            }
            AuthCode code = authCode(row.get());
            return fresh ? new CodeUse.Fresh(code) : new CodeUse.Replayed(code);
        });
    }

    @Override
    public void recordCodeIssue(byte[] codeHash, UUID familyId, String accessJti, Instant accessExp) {
        tx(r -> r.recordCodeIssue(codeHash, familyId, accessJti, accessExp));
    }

    // ----------------------------------------------------------------- jetons de rafraîchissement

    @Override
    public void insertRefreshToken(RefreshToken t) {
        RefreshTokenEntity e = new RefreshTokenEntity(t.tokenHash(), t.familyId(), t.accountId(), t.clientId(),
                t.authTime(), t.amr().toArray(String[]::new), t.issuedAt(), t.expiresAt(), t.familyExpiresAt());
        tx(r -> {
            r.insert(e);
            return null;
        });
    }

    @Override
    public RefreshUse useRefreshToken(byte[] tokenHash, Instant now) {
        return tx(r -> {
            boolean fresh = r.markRefreshUsed(tokenHash, now) == 1;
            Optional<RefreshTokenEntity> row = r.refreshToken(tokenHash);
            if (row.isEmpty()) {
                return new RefreshUse.Unknown();
            }
            RefreshToken token = refresh(row.get());
            return fresh ? new RefreshUse.Fresh(token) : new RefreshUse.Reused(token);
        });
    }

    @Override
    public List<IssuedAccess> revokeFamily(UUID familyId, Instant now) {
        return tx(r -> {
            r.revokeFamily(familyId, now);
            List<IssuedAccess> issued = new ArrayList<>();
            for (RefreshTokenEntity t : r.refreshTokensIssuingAccess(familyId)) {
                issued.add(new IssuedAccess(t.accessJti, t.accessExp));
            }
            for (AuthCodeEntity c : r.codesIssuingAccess(familyId)) {
                issued.add(new IssuedAccess(c.accessJti, c.accessExp));
            }
            return issued;
        });
    }

    @Override
    public void recordRefreshAccess(byte[] tokenHash, String accessJti, Instant accessExp) {
        tx(r -> r.recordRefreshAccess(tokenHash, accessJti, accessExp));
    }

    // ----------------------------------------------------------------- codes de secours

    @Override
    public void replaceRecoveryCodes(UUID accountId, List<String> phcs, Instant now) {
        List<RecoveryCodeEntity> fresh = new ArrayList<>();
        for (String phc : phcs) {
            fresh.add(new RecoveryCodeEntity(accountId, phc));
        }
        tx(r -> {
            r.invalidateRecoveryCodes(accountId, now);
            r.insertAll(fresh);
            return null;
        });
    }

    @Override
    public List<StoredRecoveryCode> unusedRecoveryCodes(UUID accountId) {
        return tx(r -> {
            List<StoredRecoveryCode> out = new ArrayList<>();
            for (RecoveryCodeEntity c : r.unusedRecoveryCodes(accountId)) {
                out.add(new StoredRecoveryCode(c.id, c.codePhc));
            }
            return out;
        });
    }

    @Override
    public boolean useRecoveryCode(long id, Instant now) {
        return tx(r -> r.useRecoveryCode(id, now)) == 1;
    }

    // ----------------------------------------------------------------- correspondances

    private static Account account(AccountEntity e) {
        return new Account(e.id, e.login, e.passwordPhc, e.totpSecretEnc, e.totpConfirmed, e.totpPendingEnc,
                e.totpLastStep, List.of(e.roles), e.etab,
                new ThrottlePolicy.State(e.failedCount, e.failureWindowStart, e.lockoutLevel, e.lockedUntil));
    }

    private static AuthCode authCode(AuthCodeEntity e) {
        return new AuthCode(e.codeHash, e.accountId, e.clientId, e.redirectUri, e.codeChallenge, e.authTime,
                List.of(e.amr), e.expiresAt, e.usedAt, e.familyId, e.accessJti, e.accessExp);
    }

    private static RefreshToken refresh(RefreshTokenEntity e) {
        return new RefreshToken(e.tokenHash, e.familyId, e.accountId, e.clientId, e.authTime, List.of(e.amr),
                e.issuedAt, e.expiresAt, e.familyExpiresAt, e.usedAt, e.revokedAt, e.accessJti, e.accessExp);
    }
}
