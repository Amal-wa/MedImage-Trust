package tn.medimagetrust.iam.mfa;

import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Enrôlement TOTP d'un compte authentifié (changement d'appareil) : {@code POST /mfa/enroll} crée un secret en
 * attente et renvoie <b>une seule fois</b> l'URI {@code otpauth://} ; {@code POST /mfa/confirm} l'active après un
 * premier code juste et renvoie <b>une seule fois</b> 10 codes de secours neufs (les anciens sont invalidés). Le
 * secret actif reste valable jusqu'à la confirmation.
 *
 * <p>Le premier TOTP d'un compte est créé avec le compte (outil d'administration) et confirmé à la première
 * connexion ({@code iam.oauth.LoginService}).</p>
 *
 * <p><b>Essais limités par compte</b> : même règle qu'à la connexion ({@code ThrottlePolicy}), essai compté avant la vérification.
 * Compteur propre à cette adresse : une confirmation réussie ne remet pas à zéro celui du mot de passe. Un nouvel enrôlement
 * ne remet rien à zéro.</p>
 *
 * <p>Le tenant de chaque opération est le {@code tid} du jeton d'accès vérifié ({@code MfaResource}).</p>
 */
public final class MfaService {

    private final IamStore store;
    private final TotpSecretCipher cipher;
    private final PasswordHasher hasher;
    private final ThrottleStore throttle;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;
    private final SecureRandom random;
    private final String issuer;

    public MfaService(IamStore store, TotpSecretCipher cipher, PasswordHasher hasher, ThrottleStore throttle,
                      Supplier<Optional<AuditSink>> audit, Clock clock, SecureRandom random, String issuer) {
        this.store = Objects.requireNonNull(store, "store");
        this.cipher = Objects.requireNonNull(cipher, "cipher");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.throttle = Objects.requireNonNull(throttle, "throttle");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
        this.issuer = Objects.requireNonNull(issuer, "issuer");
    }

    /**
     * Nouveau secret en attente ; URI {@code otpauth://}, ou vide si la session ne vaut plus (compte absent, désactivé,
     * second facteur réinitialisé) : un second facteur retiré ne se remplace que par un code d'activation.
     *
     * @param authTime authentification de la session (jeton vérifié)
     */
    public Optional<String> enroll(UUID tenant, UUID accountId, Instant authTime) {
        Optional<Account> account = store.findAccount(tenant, accountId).filter(a -> a.allowsSession(authTime));
        if (account.isEmpty()) {
            return Optional.empty();
        }
        byte[] secret = Totp.newSecret(random);
        try {
            store.setPendingTotp(tenant, accountId, cipher.seal(accountId, secret));
            return Optional.of(Totp.otpauthUri(issuer, account.get().login(), secret));
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /**
     * Active le secret en attente si {@code code} est juste (fenêtre ±1 pas, anti-rejeu) ; renvoie les 10 codes de
     * secours neufs, ou vide (code faux, rejoué, aucun secret en attente, trop d'essais).
     */
    public Optional<List<String>> confirm(UUID tenant, UUID accountId, Instant authTime, String code) {
        Optional<Account> account = store.findAccount(tenant, accountId).filter(a -> a.allowsSession(authTime));
        byte[] pending = account.map(Account::totpPendingEnc).orElse(null);
        if (pending == null) {
            return refused(tenant, accountId, "enroll_refused");
        }
        Instant now = clock.instant();
        String key = "mfa/" + tenant + "/" + accountId;
        if (!throttle.takeAttempt(ThrottleStore.Scope.LOGIN, key, now)) {
            return refused(tenant, accountId, "enroll_locked");
        }
        byte[] secret = cipher.open(accountId, pending);
        OptionalLong step;
        try {
            step = Totp.verify(secret, code, now, account.get().totpLastStep());
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
        if (step.isEmpty() || !store.activatePendingTotp(tenant, accountId, pending, pending, step.getAsLong())) {
            return refused(tenant, accountId, "enroll_refused");
        }
        throttle.success(ThrottleStore.Scope.LOGIN, key);
        List<String> codes = RecoveryCodes.generate(random);
        List<String> phcs = new ArrayList<>(codes.size());
        for (String c : codes) {
            phcs.add(hasher.hash(RecoveryCodes.hashInput(c)));
        }
        store.replaceRecoveryCodes(tenant, accountId, phcs, now);
        return Optional.of(codes);
    }

    private Optional<List<String>> refused(UUID tenant, UUID accountId, String reason) {
        Audit.record(audit.get(), AuditEvent.of(tenant, AuditEventType.MFA_FAILURE, accountId.toString(), null,
                AuditOutcome.FAILURE, reason, clock));
        return Optional.empty();
    }
}
