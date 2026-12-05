package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * {@link IamStore} en mémoire, mêmes règles atomiques que {@code RepositoryIamStore} (sources de test seulement).
 *
 * <p>Codes et jetons de rafraîchissement ne sont plus stockés (jetons chiffrés) : {@link #authCodeCount} et
 * {@link #refreshTokenCount} comptent ceux qui ont été <b>émis</b>, par {@link CountingGrantTokens}, pour les tests
 * de contournement (aucune émission sans connexion complète ou échange valide).</p>
 */
public final class InMemoryIamStore implements IamStore {

    private final Map<UUID, Account> accounts = new LinkedHashMap<>();
    private final AtomicInteger codesIssued = new AtomicInteger();
    private final AtomicInteger refreshIssued = new AtomicInteger();
    private final List<long[]> recoveryState = new ArrayList<>();
    private final Map<Long, Object[]> recovery = new LinkedHashMap<>();
    private long nextRecovery = 1;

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
    public synchronized Optional<ThrottlePolicy.State> recordFailure(UUID id, Instant now) {
        Account a = accounts.get(id);
        if (a == null) {
            return Optional.empty();
        }
        ThrottlePolicy.State next = ThrottlePolicy.onFailure(a.throttle(), now);
        saveThrottle(id, next);
        return Optional.of(next);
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
    public int authCodeCount() {
        return codesIssued.get();
    }

    /** Nombre de jetons de rafraîchissement émis (tests de contournement : aucun jeton sans échange valide). */
    public int refreshTokenCount() {
        return refreshIssued.get();
    }

    void countCode() {
        codesIssued.incrementAndGet();
    }

    void countRefresh() {
        refreshIssued.incrementAndGet();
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
