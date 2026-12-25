package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.account.Activation;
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

    /** Lectures de la liste des comptes. */
    public int listReads;
    private final Map<UUID, TenantInfo> tenants = new LinkedHashMap<>();
    private final Map<UUID, Account> accounts = new LinkedHashMap<>();
    private final AtomicInteger codesIssued = new AtomicInteger();
    private final AtomicInteger refreshIssued = new AtomicInteger();
    private final List<long[]> recoveryState = new ArrayList<>();
    private final Map<Long, Object[]> recovery = new LinkedHashMap<>();
    private long nextRecovery = 1;
    /** Codes d'activation ouverts ; un code fermé est retiré. */
    private final Map<UUID, Activation> activations = new LinkedHashMap<>();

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
                a.disabled(), a.sessionsFrom(), a.rolesVersion());
    }

    private static Account access(Account a, List<String> roles, boolean disabled, Instant sessionsFrom) {
        return new Account(a.tenant(), a.id(), a.login(), a.passwordPhc(), a.totpSecretEnc(), a.totpConfirmed(),
                a.totpPendingEnc(), a.totpLastStep(), roles, a.etab(), a.throttle(), disabled, sessionsFrom,
                a.rolesVersion() + (a.roles().equals(roles) ? 0 : 1)); // comme le déclencheur de V13
    }

    private void closeActivations(UUID account) {
        activations.values().removeIf(x -> x.account().equals(account));
    }

    @Override
    public synchronized List<Account> listAccounts(UUID tenant, String after, int limit) {
        listReads++;
        return accounts.values().stream().filter(a -> a.tenant().equals(tenant) && !a.roles().contains("service")
                        && a.login().compareTo(after) > 0)
                .sorted(java.util.Comparator.comparing(Account::login)).limit(limit).toList();
    }

    @Override
    public synchronized List<Activation> openActivations(UUID tenant, List<UUID> ids) {
        return activations.values().stream()
                .filter(x -> ids.contains(x.account()) && in(tenant, x.account()) != null).toList();
    }

    @Override
    public synchronized boolean createPendingAccount(UUID tenant, String login, List<String> roles, String etab,
                                                     Activation activation) {
        if (findAccountByLogin(tenant, login).isPresent()) {
            return false;
        }
        createAccount(new Account(tenant, activation.account(), login, null, null, false, null, 0, roles, etab,
                ThrottlePolicy.State.CLEAR));
        activations.put(activation.id(), activation);
        return true;
    }

    @Override
    public synchronized boolean updateAccess(Account expected, List<String> roles, boolean disabled, Instant now) {
        Account a = in(expected.tenant(), expected.id());
        if (a == null || a.disabled() != expected.disabled() || !a.roles().equals(expected.roles())) {
            return false;
        }
        accounts.put(a.id(), access(a, roles, disabled, disabled && !a.disabled() ? now : a.sessionsFrom()));
        return true;
    }

    @Override
    public synchronized boolean issueActivation(UUID tenant, Activation activation, Reset reset) {
        Account a = in(tenant, activation.account());
        if (a == null || a.disabled() || !(reset == Reset.PASSWORD ? a.passwordPhc() != null
                : a.activated() == (reset == Reset.SECOND_FACTOR))) {
            return false;
        }
        if (reset != Reset.NONE) {
            accounts.put(a.id(), access(with(a, reset == Reset.PASSWORD ? null : a.passwordPhc(), null, false, null, a.totpLastStep(), a.throttle()),
                    a.roles(), false, activation.createdAt()));
            replaceRecoveryCodes(tenant, a.id(), List.of(), activation.createdAt());
        }
        closeActivations(a.id());
        activations.put(activation.id(), activation);
        return true;
    }

    @Override
    public synchronized boolean completeActivation(UUID tenant, Activation activation, byte[] expectedPending,
                                                   long step, String passwordPhc, List<String> recoveryPhcs,
                                                   Instant now) {
        Account a = in(tenant, activation.account());
        if (a == null || a.disabled() || !Arrays.equals(a.totpPendingEnc(), expectedPending)
                || !activations.containsKey(activation.id()) || !now.isBefore(activation.expiresAt())) {
            return false;
        }
        activations.remove(activation.id());
        accounts.put(a.id(), with(a, passwordPhc != null ? passwordPhc : a.passwordPhc(), expectedPending, true, null,
                step, a.throttle()));
        replaceRecoveryCodes(tenant, a.id(), recoveryPhcs, now);
        return true;
    }

    @Override
    public synchronized boolean setDisabled(UUID tenant, UUID id, boolean disabled, Instant now) {
        Account a = in(tenant, id);
        if (a == null) {
            return false;
        }
        accounts.put(id, access(a, a.roles(), disabled, disabled ? now : a.sessionsFrom()));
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
        accounts.put(id, access(accounts.get(id), a.roles(), a.disabled(), now));
        closeActivations(id);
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
    public synchronized boolean takeAttempt(UUID tenant, UUID id, Instant now) {
        Account a = in(tenant, id);
        if (a == null || ThrottlePolicy.waitRemaining(a.throttle(), now).isPresent()) {
            return false;
        }
        saveThrottle(tenant, id, ThrottlePolicy.onFailure(a.throttle(), now));
        return true;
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
        if (a == null || a.totpSecretEnc() == null || !Arrays.equals(a.totpPendingEnc(), expectedPending)
                || a.totpLastStep() >= step) {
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
