package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** {@link IamStore} en mémoire, mêmes règles atomiques que {@code RepositoryIamStore} (sources de test seulement). */
public final class InMemoryIamStore implements IamStore {

    private final Map<UUID, Account> accounts = new LinkedHashMap<>();
    private final Map<ByteBuffer, AuthCode> codes = new LinkedHashMap<>();
    private final Map<ByteBuffer, RefreshToken> refresh = new LinkedHashMap<>();
    private final List<long[]> recoveryState = new ArrayList<>();
    private final Map<Long, Object[]> recovery = new LinkedHashMap<>();
    private long nextRecovery = 1;

    private static ByteBuffer key(byte[] b) {
        return ByteBuffer.wrap(b.clone());
    }

    @Override
    public synchronized Optional<Account> findAccountByLogin(String login) {
        return accounts.values().stream().filter(a -> a.login().equals(login)).findFirst();
    }

    @Override
    public synchronized Optional<Account> findAccount(UUID id) {
        return Optional.ofNullable(accounts.get(id));
    }

    @Override
    public synchronized void createAccount(Account account) {
        if (findAccountByLogin(account.login()).isPresent() || accounts.containsKey(account.id())) {
            throw new IllegalStateException("compte déjà présent");
        }
        accounts.put(account.id(), account);
    }

    private Account with(Account a, String phc, byte[] secret, boolean confirmed, byte[] pending, long step,
                         ThrottlePolicy.State throttle) {
        return new Account(a.id(), a.login(), phc, secret, confirmed, pending, step, a.roles(), a.etab(), throttle);
    }

    @Override
    public synchronized void saveThrottle(UUID id, ThrottlePolicy.State state) {
        Account a = accounts.get(id);
        accounts.put(id, with(a, a.passwordPhc(), a.totpSecretEnc(), a.totpConfirmed(), a.totpPendingEnc(),
                a.totpLastStep(), state));
    }

    @Override
    public synchronized void updatePassword(UUID id, String phc) {
        Account a = accounts.get(id);
        accounts.put(id, with(a, phc, a.totpSecretEnc(), a.totpConfirmed(), a.totpPendingEnc(), a.totpLastStep(),
                a.throttle()));
    }

    @Override
    public synchronized boolean advanceTotpStep(UUID id, long step) {
        Account a = accounts.get(id);
        if (a == null || !a.totpConfirmed() || a.totpLastStep() >= step) {
            return false;
        }
        accounts.put(id, with(a, a.passwordPhc(), a.totpSecretEnc(), true, a.totpPendingEnc(), step, a.throttle()));
        return true;
    }

    @Override
    public synchronized boolean confirmTotp(UUID id, long step) {
        Account a = accounts.get(id);
        if (a == null || a.totpConfirmed() || a.totpSecretEnc() == null || a.totpLastStep() >= step) {
            return false;
        }
        accounts.put(id, with(a, a.passwordPhc(), a.totpSecretEnc(), true, a.totpPendingEnc(), step, a.throttle()));
        return true;
    }

    @Override
    public synchronized void setPendingTotp(UUID id, byte[] sealed) {
        Account a = accounts.get(id);
        accounts.put(id, with(a, a.passwordPhc(), a.totpSecretEnc(), a.totpConfirmed(), sealed, a.totpLastStep(),
                a.throttle()));
    }

    @Override
    public synchronized boolean activatePendingTotp(UUID id, byte[] expectedPending, byte[] sealedForActive,
                                                    long step) {
        Account a = accounts.get(id);
        if (a == null || !Arrays.equals(a.totpPendingEnc(), expectedPending)) {
            return false;
        }
        accounts.put(id, with(a, a.passwordPhc(), sealedForActive, true, null, step, a.throttle()));
        return true;
    }

    /** Nombre de codes d'autorisation émis (tests de contournement : aucun code sans connexion complète). */
    public synchronized int authCodeCount() {
        return codes.size();
    }

    /** Nombre de jetons de rafraîchissement émis (tests de contournement : aucun jeton sans échange valide). */
    public synchronized int refreshTokenCount() {
        return refresh.size();
    }

    @Override
    public synchronized void insertAuthCode(AuthCode code) {
        codes.put(key(code.codeHash()), code);
    }

    @Override
    public synchronized CodeUse consumeAuthCode(byte[] codeHash, Instant now) {
        AuthCode c = codes.get(key(codeHash));
        if (c == null) {
            return new CodeUse.Unknown();
        }
        if (c.usedAt() != null) {
            return new CodeUse.Replayed(c);
        }
        AuthCode used = new AuthCode(c.codeHash(), c.accountId(), c.clientId(), c.redirectUri(), c.codeChallenge(),
                c.authTime(), c.amr(), c.expiresAt(), now, c.familyId(), c.accessJti(), c.accessExp());
        codes.put(key(codeHash), used);
        return new CodeUse.Fresh(used);
    }

    @Override
    public synchronized void recordCodeIssue(byte[] codeHash, UUID familyId, String accessJti, Instant accessExp) {
        AuthCode c = codes.get(key(codeHash));
        codes.put(key(codeHash), new AuthCode(c.codeHash(), c.accountId(), c.clientId(), c.redirectUri(),
                c.codeChallenge(), c.authTime(), c.amr(), c.expiresAt(), c.usedAt(), familyId, accessJti, accessExp));
    }

    /** Pour les tests : vieillit un code (expiration). */
    public synchronized void expireAllCodes(Instant when) {
        codes.replaceAll((k, c) -> new AuthCode(c.codeHash(), c.accountId(), c.clientId(), c.redirectUri(),
                c.codeChallenge(), c.authTime(), c.amr(), when, c.usedAt(), c.familyId(), c.accessJti(),
                c.accessExp()));
    }

    @Override
    public synchronized void insertRefreshToken(RefreshToken token) {
        refresh.put(key(token.tokenHash()), token);
    }

    @Override
    public synchronized RefreshUse useRefreshToken(byte[] tokenHash, Instant now) {
        RefreshToken t = refresh.get(key(tokenHash));
        if (t == null) {
            return new RefreshUse.Unknown();
        }
        if (t.usedAt() != null || t.revokedAt() != null) {
            return new RefreshUse.Reused(t);
        }
        RefreshToken used = new RefreshToken(t.tokenHash(), t.familyId(), t.accountId(), t.clientId(), t.authTime(),
                t.amr(), t.issuedAt(), t.expiresAt(), t.familyExpiresAt(), now, t.revokedAt(), t.accessJti(),
                t.accessExp());
        refresh.put(key(tokenHash), used);
        return new RefreshUse.Fresh(used);
    }

    @Override
    public synchronized List<IssuedAccess> revokeFamily(UUID familyId, Instant now) {
        List<IssuedAccess> out = new ArrayList<>();
        refresh.replaceAll((k, t) -> {
            if (!t.familyId().equals(familyId)) {
                return t;
            }
            if (t.accessJti() != null) {
                out.add(new IssuedAccess(t.accessJti(), t.accessExp()));
            }
            return t.revokedAt() != null ? t : new RefreshToken(t.tokenHash(), t.familyId(), t.accountId(),
                    t.clientId(), t.authTime(), t.amr(), t.issuedAt(), t.expiresAt(), t.familyExpiresAt(), t.usedAt(),
                    now, t.accessJti(), t.accessExp());
        });
        for (AuthCode c : codes.values()) {
            if (familyId.equals(c.familyId()) && c.accessJti() != null) {
                out.add(new IssuedAccess(c.accessJti(), c.accessExp()));
            }
        }
        return out;
    }

    @Override
    public synchronized void recordRefreshAccess(byte[] tokenHash, String accessJti, Instant accessExp) {
        RefreshToken t = refresh.get(key(tokenHash));
        refresh.put(key(tokenHash), new RefreshToken(t.tokenHash(), t.familyId(), t.accountId(), t.clientId(),
                t.authTime(), t.amr(), t.issuedAt(), t.expiresAt(), t.familyExpiresAt(), t.usedAt(), t.revokedAt(),
                accessJti, accessExp));
    }

    /** Pour les tests : jetons de rafraîchissement d'une famille révoqués ? */
    public synchronized boolean familyRevoked(UUID familyId) {
        return refresh.values().stream().filter(t -> t.familyId().equals(familyId))
                .allMatch(t -> t.revokedAt() != null);
    }

    @Override
    public synchronized void replaceRecoveryCodes(UUID accountId, List<String> phcs, Instant now) {
        recovery.replaceAll((id, v) -> v[0].equals(accountId) && v[2] == null ? new Object[] {v[0], v[1], now} : v);
        for (String phc : phcs) {
            recovery.put(nextRecovery++, new Object[] {accountId, phc, null});
        }
    }

    @Override
    public synchronized List<StoredRecoveryCode> unusedRecoveryCodes(UUID accountId) {
        List<StoredRecoveryCode> out = new ArrayList<>();
        recovery.forEach((id, v) -> {
            if (v[0].equals(accountId) && v[2] == null) {
                out.add(new StoredRecoveryCode(id, (String) v[1]));
            }
        });
        return out;
    }

    @Override
    public synchronized boolean useRecoveryCode(long id, Instant now) {
        Object[] v = recovery.get(id);
        if (v == null || v[2] != null) {
            return false;
        }
        recovery.put(id, new Object[] {v[0], v[1], now});
        return true;
    }
}
