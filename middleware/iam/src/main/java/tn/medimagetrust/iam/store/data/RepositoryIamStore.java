package tn.medimagetrust.iam.store.data;

import jakarta.persistence.EntityManagerFactory;
import org.hibernate.StatelessSession;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.account.Activation;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.FailureOrigin;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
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
 * sans texte SQL ni valeur : l'appelant refuse l'opération (échec fermé). Les opérations anti-rejeu (pas TOTP, code de
 * secours) reposent sur un {@code update … where} conditionnel. Le compteur d'échecs d'un compte est mis à jour sous
 * verrou de ligne ({@link #takeAttempt}).</p>
 *
 * <p><b>Tenant.</b> Chaque transaction est ouverte dans le tenant de l'opération ({@link DataSessions#inTransaction}) :
 * Hibernate ajoute le tenant à chaque requête et le pose à chaque insertion ({@code @TenantId}), PostgreSQL ne montre
 * que ses lignes (sécurité au niveau des lignes). Le registre des tenants est lu dans le tenant plateforme.</p>
 */
public final class RepositoryIamStore implements IamStore {

    private final DataSessions sessions;

    /** Magasin sur l'unité de persistance donnée (obtenue à chaque usage : JNDI ou injection dans le serveur). */
    public RepositoryIamStore(Supplier<EntityManagerFactory> factory) {
        this.sessions = new DataSessions(Objects.requireNonNull(factory, "factory"));
    }

    /** Erreur d'accès aux données, sans détail. */
    public static final class IamStoreException extends RuntimeException {
        private final String origin;

        IamStoreException(RuntimeException failure) {
            super("Base de données d'iam indisponible", null, false, false);
            this.origin = FailureOrigin.of(failure);
        }

        /** Origine technique, pour le journal seulement. */
        public String origin() {
            return origin;
        }
    }

    private <T> T tx(UUID tenant, Function<IamRepository, T> work) {
        try {
            return sessions.inTransaction(tenant, (StatelessSession s) -> work.apply(new IamRepository_(s)));
        } catch (RuntimeException e) {
            throw new IamStoreException(e);
        }
    }

    // ----------------------------------------------------------------- tenants

    @Override
    public Optional<TenantInfo> findTenant(UUID id) {
        return tx(TenantIds.PLATFORM, r -> r.tenant(id).map(t -> new TenantInfo(t.id, t.name,
                TenantEntity.ACTIVE.equals(t.status))));
    }

    @Override
    public Optional<TenantInfo> findTenantByName(String name) {
        Objects.requireNonNull(name, "name");
        return tx(TenantIds.PLATFORM, r -> r.tenantNamed(name).map(t -> new TenantInfo(t.id, t.name,
                TenantEntity.ACTIVE.equals(t.status))));
    }

    @Override
    public void createTenant(UUID id, String name) {
        TenantEntity t = new TenantEntity(Objects.requireNonNull(id, "id"), Objects.requireNonNull(name, "name"),
                TenantEntity.ACTIVE);
        tx(TenantIds.PLATFORM, r -> {
            r.insert(t);
            return null;
        });
    }

    // ----------------------------------------------------------------- comptes

    @Override
    public Optional<Account> findAccountByLogin(UUID tenant, String login) {
        return tx(tenant, r -> r.accountByLogin(login).map(RepositoryIamStore::account));
    }

    @Override
    public Optional<Account> findAccount(UUID tenant, UUID id) {
        return tx(tenant, r -> r.account(id).map(RepositoryIamStore::account));
    }

    @Override
    public void createAccount(Account a) {
        ThrottlePolicy.State s = a.throttle();
        AccountEntity e = new AccountEntity(a.id(), a.login(), a.passwordPhc(), a.totpSecretEnc(), a.totpConfirmed(),
                a.totpPendingEnc(), a.totpLastStep(), a.roles().toArray(String[]::new), a.etab(), s.failedCount(),
                s.windowStart(), s.lockoutLevel(), s.lockedUntil());
        e.disabled = a.disabled();
        tx(a.tenant(), r -> {
            r.insert(e);
            return null;
        });
    }

    @Override
    public boolean setDisabled(UUID tenant, UUID id, boolean disabled, Instant now) {
        return tx(tenant, r -> {
            if (r.setDisabled(id, disabled) != 1) {
                return false;
            }
            if (disabled) {
                r.closeSessions(id, now);
            }
            return true;
        });
    }

    @Override
    public boolean resetSecondFactor(UUID tenant, UUID id, byte[] sealedSecret, List<String> recoveryPhcs,
                                     Instant now) {
        List<RecoveryCodeEntity> fresh = new ArrayList<>();
        for (String phc : recoveryPhcs) {
            fresh.add(new RecoveryCodeEntity(id, phc));
        }
        return tx(tenant, r -> {
            if (r.resetSecondFactor(id, sealedSecret) != 1) {
                return false;
            }
            r.invalidateRecoveryCodes(id, now);
            r.insertAll(fresh);
            r.closeActivations(id, now);
            r.closeSessions(id, now);
            return true;
        });
    }

    // ----------------------------------------------------------------- comptes gérés par l'API, activation

    @Override
    public List<Account> listAccounts(UUID tenant, String after, int limit) {
        return tx(tenant, r -> r.accountsAfter(after, limit).stream().map(RepositoryIamStore::account).toList());
    }

    @Override
    public List<Activation> openActivations(UUID tenant, List<UUID> accounts) {
        if (accounts.isEmpty()) {
            return List.of();
        }
        return tx(tenant, r -> r.openActivations(accounts).stream().map(AccountActivationEntity::toActivation).toList());
    }

    @Override
    public boolean createPendingAccount(UUID tenant, String login, List<String> roles, String etab,
                                        Activation activation) {
        return tx(tenant, r -> {
            if (r.insertPending(tenant, activation.account(), login, roles.toArray(String[]::new), etab) != 1) {
                return false;
            }
            r.insert(new AccountActivationEntity(activation));
            return true;
        });
    }

    @Override
    public boolean updateAccess(Account expected, List<String> roles, boolean disabled, Instant now) {
        UUID id = expected.id();
        return tx(expected.tenant(), r -> {
            AccountEntity current = r.lockedAccount(id).orElse(null);
            if (current == null || current.disabled != expected.disabled()
                    || !List.of(current.roles).equals(expected.roles())) {
                return false;
            }
            r.setAccess(id, roles.toArray(String[]::new), disabled);
            if (disabled && !current.disabled) {
                r.closeSessions(id, now);
            }
            return true;
        });
    }

    @Override
    public boolean issueActivation(UUID tenant, Activation activation, Reset reset) {
        UUID id = activation.account();
        Instant now = activation.createdAt();
        return tx(tenant, r -> {
            Account current = r.lockedAccount(id).map(RepositoryIamStore::account).orElse(null);
            if (current == null || current.disabled()
                    || !(reset == Reset.PASSWORD ? current.passwordPhc() != null
                            : current.activated() == (reset == Reset.SECOND_FACTOR))) {
                return false;
            }
            if (reset != Reset.NONE) {
                if (reset == Reset.SECOND_FACTOR) {
                    r.removeSecondFactor(id);
                } else if (!r.forgetPassword(id)) {
                    return false;
                }
                r.invalidateRecoveryCodes(id, now);
                r.closeSessions(id, now);
            }
            r.closeActivations(id, now);
            r.insert(new AccountActivationEntity(activation));
            return true;
        });
    }

    @Override
    public boolean completeActivation(UUID tenant, Activation activation, byte[] expectedPending, long step,
                                      String passwordPhc, List<String> recoveryPhcs, Instant now) {
        UUID id = activation.account();
        return tx(tenant, r -> {
            AccountEntity current = r.lockedAccount(id).orElse(null);
            if (current == null || current.disabled || !Arrays.equals(current.totpPendingEnc, expectedPending)
                    || r.useActivation(activation.id(), now) != 1) {
                return false;
            }
            r.activate(id, expectedPending, step, passwordPhc != null ? passwordPhc : current.passwordPhc);
            r.invalidateRecoveryCodes(id, now);
            r.insertAll(recoveryPhcs.stream().map(phc -> new RecoveryCodeEntity(id, phc)).toList());
            return true;
        });
    }

    @Override
    public void saveThrottle(UUID tenant, UUID id, ThrottlePolicy.State s) {
        tx(tenant, r -> r.saveThrottle(id, s.failedCount(), s.windowStart(), s.lockoutLevel(), s.lockedUntil()));
    }

    @Override
    public boolean takeAttempt(UUID tenant, UUID id, Instant now) {
        return tx(tenant, r -> r.lockedAccount(id).map(e -> {
            ThrottlePolicy.State state =
                    new ThrottlePolicy.State(e.failedCount, e.failureWindowStart, e.lockoutLevel, e.lockedUntil);
            if (ThrottlePolicy.waitRemaining(state, now).isPresent()) {
                return false;
            }
            ThrottlePolicy.State next = ThrottlePolicy.onFailure(state, now);
            r.saveThrottle(id, next.failedCount(), next.windowStart(), next.lockoutLevel(), next.lockedUntil());
            return true;
        }).orElse(false));
    }

    /**
     * Purge des entrées expirées (liste partagée, compteurs inactifs) ; appelée par la minuterie
     * {@code iam.ExpiredEntriesPurge}.
     *
     * @return nombre d'entrées supprimées
     */
    public long purgeExpired() {
        return tx(TenantIds.PLATFORM, IamRepository::purgeExpired);
    }

    /**
     * Entretien des alertes, établissement par établissement, chacun dans sa transaction : deux chaînes d'audit ne sont jamais
     * verrouillées ensemble. Un établissement en échec n'arrête pas les autres ; il est repris au passage suivant.
     *
     * @return nombre de compteurs retirés
     */
    public long sweepWatch(Instant now) {
        long removed = 0;
        for (UUID tenant : tx(TenantIds.PLATFORM, IamRepository::tenants)) {
            try {
                removed += tx(tenant, r -> r.sweepWatch(now));
            } catch (IamStoreException e) {
                SafeLog.warn("Entretien des alertes d''un établissement en échec ({0})", e.origin());
            }
        }
        return removed;
    }

    @Override
    public void updatePassword(UUID tenant, UUID id, String phc) {
        tx(tenant, r -> r.updatePassword(id, phc));
    }

    @Override
    public boolean advanceTotpStep(UUID tenant, UUID id, long step) {
        return tx(tenant, r -> r.advanceTotpStep(id, step)) == 1;
    }

    @Override
    public boolean confirmTotp(UUID tenant, UUID id, long step) {
        return tx(tenant, r -> r.confirmTotp(id, step)) == 1;
    }

    @Override
    public void setPendingTotp(UUID tenant, UUID id, byte[] sealed) {
        tx(tenant, r -> r.setPendingTotp(id, sealed));
    }

    @Override
    public boolean activatePendingTotp(UUID tenant, UUID id, byte[] expectedPending, byte[] sealedForActive,
                                       long step) {
        return tx(tenant, r -> r.activatePendingTotp(id, expectedPending, sealedForActive, step)) == 1;
    }

    // ----------------------------------------------------------------- codes de secours

    @Override
    public void replaceRecoveryCodes(UUID tenant, UUID accountId, List<String> phcs, Instant now) {
        List<RecoveryCodeEntity> fresh = new ArrayList<>();
        for (String phc : phcs) {
            fresh.add(new RecoveryCodeEntity(accountId, phc));
        }
        tx(tenant, r -> {
            r.invalidateRecoveryCodes(accountId, now);
            r.insertAll(fresh);
            return null;
        });
    }

    @Override
    public void createRecoveryCodes(UUID tenant, UUID accountId, List<String> phcs) {
        List<RecoveryCodeEntity> fresh = new ArrayList<>();
        for (String phc : phcs) {
            fresh.add(new RecoveryCodeEntity(accountId, phc));
        }
        tx(tenant, r -> {
            r.insertAll(fresh);
            return null;
        });
    }

    @Override
    public List<StoredRecoveryCode> unusedRecoveryCodes(UUID tenant, UUID accountId) {
        return tx(tenant, r -> {
            List<StoredRecoveryCode> out = new ArrayList<>();
            for (RecoveryCodeEntity c : r.unusedRecoveryCodes(accountId)) {
                out.add(new StoredRecoveryCode(c.id, c.codePhc));
            }
            return out;
        });
    }

    @Override
    public boolean useRecoveryCode(UUID tenant, long id, Instant now) {
        return tx(tenant, r -> r.useRecoveryCode(id, now)) == 1;
    }

    // ----------------------------------------------------------------- correspondances

    private static Account account(AccountEntity e) {
        return new Account(e.tenantId, e.id, e.login, e.passwordPhc, e.totpSecretEnc, e.totpConfirmed, e.totpPendingEnc,
                e.totpLastStep, List.of(e.roles), e.etab,
                new ThrottlePolicy.State(e.failedCount, e.failureWindowStart, e.lockoutLevel, e.lockedUntil), e.disabled,
                e.sessionsFrom, e.rolesVersion);
    }
}
