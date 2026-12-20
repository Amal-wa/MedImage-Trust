package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.common.tenant.TenantIds;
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
 *
 * <p><b>Tenants.</b> Chaque lecture ou écriture d'un compte ou d'un code de secours est filtrée par le tenant passé,
 * comme le filtre {@code @TenantId} d'Hibernate et la sécurité au niveau des lignes : un compte d'un autre tenant est
 * introuvable. L'identifiant de connexion est unique par tenant. {@link #suspendTenant} simule un tenant suspendu.</p>
 */
public final class InMemoryIamStore implements IamStore {

    private final Map<UUID, TenantInfo> tenants = new LinkedHashMap<>();
    private final Map<UUID, Account> accounts = new LinkedHashMap<>();
    private final AtomicInteger codesIssued = new AtomicInteger();
    private final AtomicInteger refreshIssued = new AtomicInteger();
    private final List<long[]> recoveryState = new ArrayList<>();
    private final Map<Long, Object[]> recovery = new LinkedHashMap<>();
    private long nextRecovery = 1;

    @Override
    public synchronized Optional<TenantInfo> findTenant(UUID id) {
        return Optional.ofNullable(tenants.get(id));
    }

    @Override
    public synchronized Optional<TenantInfo> findTenantByName(String name) {
        return tenants.values().stream().filter(t -> t.name().equals(name)).findFirst();
    }

    @Override
    public synchronized void createTenant(UUID id, String name) {
        // Comme la base : identifiant et nom uniques (clé primaire, contrainte UNIQUE sur name).
        if (TenantIds.PLATFORM.equals(id) || tenants.containsKey(id) || findTenantByName(name).isPresent()) {
            throw new IllegalStateException("tenant déjà présent");
        }
        tenants.put(id, new TenantInfo(id, name, true));
    }

    /** Suspend un tenant (comme {@code UPDATE tenant SET status = 'suspended'}). */
    public synchronized void suspendTenant(UUID id) {
        TenantInfo t = tenants.get(id);
        tenants.put(id, new TenantInfo(id, t.name(), false));
    }

    /** Compte du tenant donné, ou {@code null} : un compte d'un autre tenant est introuvable. */
    private Account in(UUID tenant, UUID id) {
        Account a = accounts.get(id);
        return a != null && a.tenant().equals(tenant) ? a : null;
    }

    @Override
    public synchronized Optional<Account> findAccountByLogin(UUID tenant, String login) {
        return accounts.values().stream()
                .filter(a -> a.tenant().equals(tenant) && a.login().equals(login)).findFirst();
    }

    @Override
    public synchronized Optional<Account> findAccount(UUID tenant, UUID id) {
        return Optional.ofNullable(in(tenant, id));
    }

    @Override
    public synchronized void createAccount(Account account) {
        if (!tenants.containsKey(account.tenant()) || findAccountByLogin(account.tenant(), account.login()).isPresent()
                || accounts.containsKey(account.id())) {
            throw new IllegalStateException("tenant absent ou compte déjà présent");
        }
        accounts.put(account.id(), account);
    }

    private Account with(Account a, String phc, byte[] secret, boolean confirmed, byte[] pending, long step,
                         ThrottlePolicy.State throttle) {
        return new Account(a.tenant(), a.id(), a.login(), phc, secret, confirmed, pending, step, a.roles(), a.etab(), throttle,
                a.disabled());
    }

    @Override
    public synchronized boolean setDisabled(UUID tenant, UUID id, boolean disabled) {
        Account a = in(tenant, id);
        if (a == null) {
            return false;
        }
        accounts.put(id, new Account(a.tenant(), a.id(), a.login(), a.passwordPhc(), a.totpSecretEnc(),
                a.totpConfirmed(), a.totpPendingEnc(), a.totpLastStep(), a.roles(), a.etab(), a.throttle(), disabled));
        return true;
    }

    @Override
    public synchronized boolean resetSecondFactor(UUID tenant, UUID id, byte[] sealedSecret, List<String> recoveryPhcs,
                                                  Instant now) {
        Account a = in(tenant, id);
        if (a == null) {
            return false;
        }
        accounts.put(id, with(a, a.passwordPhc(), sealedSecret, false, null, a.totpLastStep(), a.throttle()));
        replaceRecoveryCodes(tenant, id, recoveryPhcs, now);
        return true;
    }

    @Override
    public synchronized void saveThrottle(UUID tenant, UUID id, ThrottlePolicy.State state) {
        Account a = in(tenant, id);
        if (a == null) {
            return; // comme un UPDATE sans ligne visible
        }
        accounts.put(id, with(a, a.passwordPhc(), a.totpSecretEnc(), a.totpConfirmed(), a.totpPendingEnc(),
                a.totpLastStep(), state));
    }

    @Override
    public synchronized Optional<ThrottlePolicy.State> recordFailure(UUID tenant, UUID id, Instant now) {
        Account a = in(tenant, id);
        if (a == null) {
            return Optional.empty();
        }
        ThrottlePolicy.State next = ThrottlePolicy.onFailure(a.throttle(), now);
        saveThrottle(tenant, id, next);
        return Optional.of(next);
    }

    @Override
    public synchronized void updatePassword(UUID tenant, UUID id, String phc) {
        Account a = in(tenant, id);
        if (a == null) {
            return; // comme un UPDATE sans ligne visible
        }
        accounts.put(id, with(a, phc, a.totpSecretEnc(), a.totpConfirmed(), a.totpPendingEnc(), a.totpLastStep(),
                a.throttle()));
    }

    @Override
    public synchronized boolean advanceTotpStep(UUID tenant, UUID id, long step) {
        Account a = in(tenant, id);
        if (a == null || !a.totpConfirmed() || a.totpLastStep() >= step) {
            return false;
        }
        accounts.put(id, with(a, a.passwordPhc(), a.totpSecretEnc(), true, a.totpPendingEnc(), step, a.throttle()));
        return true;
    }

    @Override
    public synchronized boolean confirmTotp(UUID tenant, UUID id, long step) {
        Account a = in(tenant, id);
        if (a == null || a.totpConfirmed() || a.totpSecretEnc() == null || a.totpLastStep() >= step) {
            return false;
        }
        accounts.put(id, with(a, a.passwordPhc(), a.totpSecretEnc(), true, a.totpPendingEnc(), step, a.throttle()));
        return true;
    }

    @Override
    public synchronized void setPendingTotp(UUID tenant, UUID id, byte[] sealed) {
        Account a = in(tenant, id);
        if (a == null) {
            return; // comme un UPDATE sans ligne visible
        }
        accounts.put(id, with(a, a.passwordPhc(), a.totpSecretEnc(), a.totpConfirmed(), sealed, a.totpLastStep(),
                a.throttle()));
    }

    @Override
    public synchronized boolean activatePendingTotp(UUID tenant, UUID id, byte[] expectedPending, byte[] sealedForActive,
                                                    long step) {
        Account a = in(tenant, id);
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
    public synchronized void replaceRecoveryCodes(UUID tenant, UUID accountId, List<String> phcs, Instant now) {
        if (in(tenant, accountId) == null) {
            throw new IllegalStateException("compte absent de ce tenant");
        }
        recovery.replaceAll((id, v) -> v[0].equals(accountId) && v[2] == null ? new Object[] {v[0], v[1], now} : v);
        for (String phc : phcs) {
            recovery.put(nextRecovery++, new Object[] {accountId, phc, null});
        }
    }

    @Override
    public synchronized void createRecoveryCodes(UUID tenant, UUID accountId, List<String> phcs) {
        if (in(tenant, accountId) == null) {
            throw new IllegalStateException("compte absent de ce tenant");
        }
        for (String phc : phcs) {
            recovery.put(nextRecovery++, new Object[] {accountId, phc, null});
        }
    }

    @Override
    public synchronized List<StoredRecoveryCode> unusedRecoveryCodes(UUID tenant, UUID accountId) {
        List<StoredRecoveryCode> out = new ArrayList<>();
        if (in(tenant, accountId) == null) {
            return out;
        }
        recovery.forEach((id, v) -> {
            if (v[0].equals(accountId) && v[2] == null) {
                out.add(new StoredRecoveryCode(id, (String) v[1]));
            }
        });
        return out;
    }

    @Override
    public synchronized boolean useRecoveryCode(UUID tenant, long id, Instant now) {
        Object[] v = recovery.get(id);
        if (v == null || v[2] != null || in(tenant, (UUID) v[0]) == null) {
            return false;
        }
        recovery.put(id, new Object[] {v[0], v[1], now});
        return true;
    }
}
