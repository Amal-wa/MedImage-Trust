package tn.medimagetrust.iam.account;

import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.mfa.RecoveryCodes;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.GrantTokens;
import tn.medimagetrust.iam.oauth.RefusalLog;
import tn.medimagetrust.iam.oauth.RefusalReason;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.nio.CharBuffer;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Activation d'un compte par son titulaire, sans session, avec le code à usage unique remis par l'administrateur.
 *
 * <ol>
 *   <li>{@link #begin} : code juste → secret TOTP en attente, rendu une fois. Le code reste ouvert.</li>
 *   <li>{@link #complete} : code juste, mot de passe et code TOTP → en une transaction, code fermé, mot de passe et second
 *       facteur posés, 10 codes de secours rendus une fois.</li>
 * </ol>
 *
 * <p><b>Compte neuf ou mot de passe oublié</b> : le titulaire choisit son mot de passe (politique complète). <b>Second
 * facteur réinitialisé</b> : son mot de passe actuel est exigé, avec les mêmes compteurs qu'une connexion. Ce code seul ne
 * donne donc pas le compte.</p>
 *
 * <p><b>Aucune énumération.</b> Établissement ou identifiant inconnu, aucun code ouvert, code faux, échu ou déjà utilisé,
 * compte désactivé : même refus, un seul Argon2id. Les échecs comptent pour l'adresse et pour la paire « établissement,
 * identifiant ». La raison précise n'est écrite que côté serveur ({@link RefusalLog}).</p>
 *
 * <p><b>Alerte.</b> L'administrateur connaît le code. Un compte activé depuis son adresse (pseudonymes comparés) ou depuis un
 * navigateur qui porte une de ses sessions lève une alerte pour le responsable sécurité
 * ({@code SAME_ORIGIN_ACTIVATION}). L'activation n'est pas bloquée : un poste ou une adresse de sortie peut être partagé.</p>
 *
 * <p>Une réponse propre au mot de passe ou au code TOTP n'est donnée qu'après un code d'activation juste.</p>
 */
public final class ActivationService {

    /** Résultat. */
    public sealed interface Result {
        /** Code juste : secret TOTP à enrôler ; {@code newPassword} : le titulaire doit choisir son mot de passe. */
        record Started(String otpauthUri, boolean newPassword) implements Result {
            /** Jamais le secret. */
            @Override
            public String toString() {
                return "Started";
            }
        }

        /** Compte activé ; codes de secours rendus une fois. */
        record Completed(List<String> recoveryCodes) implements Result {
            /** Jamais les codes. */
            @Override
            public String toString() {
                return "Completed";
            }
        }

        /** Refus générique (toutes les causes). */
        record Refused() implements Result {
        }

        /** Nouveau mot de passe refusé par la politique ; le code reste ouvert. */
        record PasswordRefused(PasswordPolicy.Refusal refusal) implements Result {
        }

        /** Code TOTP faux ; le code d'activation reste ouvert. */
        record TotpRefused() implements Result {
        }

        /** Trop d'échecs depuis cette adresse. */
        record Throttled(Duration retryAfter) implements Result {
        }

        /** Journal d'audit indisponible : rien n'est changé. */
        record Unavailable() implements Result {
        }
    }

    /**
     * Saisie du titulaire.
     *
     * @param clientIp     adresse de l'appel
     * @param refreshToken cookie de session joint à l'appel, ou null ; sert seulement à reconnaître le navigateur de
     *                     l'administrateur, ne donne aucun droit
     */
    public record Claim(String tenant, String login, String code, String clientIp, String refreshToken) {
        /** Jamais le code ni le cookie. */
        @Override
        public String toString() {
            return "Claim";
        }
    }

    /** Compte et code ouvert, une fois le code vérifié. */
    private record Verified(UUID tenant, Account account, Activation activation) {
    }

    /** Vérification du code : accordée, ou le résultat à rendre. */
    private record Check(Verified verified, Result refusal) {
    }

    private final IamStore store;
    private final PasswordHasher hasher;
    private final TotpSecretCipher cipher;
    private final GrantTokens grants;
    private final ThrottleStore throttle;
    private final RefusalLog refusals;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;
    private final SecureRandom random;
    private final String issuer;
    /** Liste des mots de passe courants : chargée à la première activation, jamais au déploiement. */
    private volatile PasswordPolicy policy;

    public ActivationService(IamStore store, PasswordHasher hasher, TotpSecretCipher cipher, GrantTokens grants,
                             ThrottleStore throttle, Supplier<Optional<AuditSink>> audit, Clock clock,
                             SecureRandom random, String issuer) {
        this.store = Objects.requireNonNull(store, "store");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.cipher = Objects.requireNonNull(cipher, "cipher");
        this.grants = Objects.requireNonNull(grants, "grants");
        this.throttle = Objects.requireNonNull(throttle, "throttle");
        this.refusals = new RefusalLog(throttle, audit, clock);
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
        this.issuer = Objects.requireNonNull(issuer, "issuer");
    }

    /** Journal des refus (aussi utilisé par la couche HTTP). */
    public RefusalLog refusals() {
        return refusals;
    }

    /** Vérifie le code et met un secret TOTP neuf en attente ; appelée deux fois, seul le dernier secret compte. */
    public Result begin(Claim claim) {
        Check check = verify(claim);
        if (check.verified() == null) {
            return check.refusal();
        }
        Verified v = check.verified();
        byte[] secret = Totp.newSecret(random);
        try {
            store.setPendingTotp(v.tenant(), v.account().id(), cipher.seal(v.account().id(), secret));
            return new Result.Started(Totp.otpauthUri(issuer, v.account().login(), secret),
                    v.activation().purpose().newPassword());
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /**
     * Termine l'activation.
     *
     * @param password nouveau mot de passe (compte neuf) ou mot de passe actuel (second facteur réinitialisé)
     * @param totp     code TOTP du secret rendu par {@link #begin}
     */
    public Result complete(Claim claim, String password, String totp) {
        Check check = verify(claim);
        if (check.verified() == null) {
            return check.refusal();
        }
        Verified v = check.verified();
        Account account = v.account();
        Instant now = clock.instant();
        byte[] pending = account.totpPendingEnc();
        if (pending == null) {
            return refused(claim, v, RefusalReason.ACCOUNT_PENDING, now); // première étape jamais faite
        }
        String phc = null;
        boolean newPassword = v.activation().purpose().newPassword();
        if (newPassword) {
            PasswordPolicy.Refusal refusal = policy().check(password);
            if (refusal != null) {
                return new Result.PasswordRefused(refusal);
            }
        } else {
            RefusalReason reason = checkCurrentPassword(v, password, now);
            if (reason != null) {
                return refused(claim, v, reason, now);
            }
        }
        OptionalLong step = step(account, pending, totp, now);
        if (step.isEmpty()) {
            return new Result.TotpRefused();
        }
        if (newPassword) {
            phc = hash(PasswordPolicy.hashInput(CharBuffer.wrap(password)));
        }
        List<String> codes = RecoveryCodes.generate(random);
        List<String> phcs = codes.stream().map(c -> hasher.hash(RecoveryCodes.hashInput(c))).toList();
        if (!Audit.record(audit.get(), AuditEvent.of(v.tenant(), AuditEventType.ACCOUNT_ADMIN, account.id().toString(),
                account.id() + ".act", AuditOutcome.SUCCESS, "account_activated", clock))
                || !sameOriginReported(v, claim)) {
            return new Result.Unavailable();
        }
        if (!store.completeActivation(v.tenant(), v.activation(), pending, step.getAsLong(), phc, phcs, now)) {
            return refused(claim, v, RefusalReason.BAD_ACTIVATION, now); // code utilisé ou remplacé entre-temps
        }
        store.saveThrottle(v.tenant(), account.id(), ThrottlePolicy.onSuccess());
        throttle.success(ThrottleStore.Scope.IP, claim.clientIp());
        throttle.success(ThrottleStore.Scope.LOGIN, key(claim));
        return new Result.Completed(codes);
    }

    /** Refus par défaut : toutes les vérifications sont faites, Argon2id est calculé une fois, sur le code ou à vide. */
    private Check verify(Claim claim) {
        Instant now = clock.instant();
        Optional<Duration> ipWait = throttle.waitRemaining(ThrottleStore.Scope.IP, claim.clientIp(), now);
        if (ipWait.isPresent()) {
            log(claim, null, RefusalReason.THROTTLED);
            return new Check(null, new Result.Throttled(ipWait.get()));
        }
        String code = ActivationCode.canonical(claim.code());
        if (code == null) { // ne dépend que de la saisie : refus sans Argon2id, comme une longueur de mot de passe
            throttle.failure(ThrottleStore.Scope.IP, claim.clientIp(), now);
            log(claim, null, RefusalReason.BAD_ACTIVATION);
            return new Check(null, new Result.Refused());
        }
        UUID tenant = TenantIds.parse(claim.tenant()).filter(t -> !TenantIds.PLATFORM.equals(t))
                .flatMap(store::findTenant).filter(IamStore.TenantInfo::active).map(IamStore.TenantInfo::id)
                .orElse(TenantIds.PLATFORM); // aucun compte dans la plateforme : même chemin qu'un compte inconnu
        String login = AccountService.wellFormedLogin(claim.login()) ? claim.login() : "";
        Account account = store.findAccountByLogin(tenant, login).filter(a -> a.tenant().equals(tenant)).orElse(null);
        Activation activation = store.openActivations(tenant,
                List.of(account == null ? UUID.randomUUID() : account.id())).stream().findFirst().orElse(null);
        boolean waiting = throttle.waitRemaining(ThrottleStore.Scope.LOGIN, key(claim), now).isPresent();
        boolean matches = hasher.verify(ActivationCode.hashInput(code), activation == null ? null : activation.codePhc())
                .matches();
        boolean expired = activation != null && !now.isBefore(activation.expiresAt());
        boolean granted = account != null && activation != null && matches && !expired && !waiting && !account.disabled()
                && !account.activated();
        if (granted) {
            return new Check(new Verified(tenant, account, activation), null);
        }
        throttle.failure(ThrottleStore.Scope.IP, claim.clientIp(), now);
        if (!waiting) {
            throttle.failure(ThrottleStore.Scope.LOGIN, key(claim), now);
        }
        log(claim, account, TenantIds.PLATFORM.equals(tenant) ? RefusalReason.TENANT_UNKNOWN
                : account == null ? RefusalReason.UNKNOWN_LOGIN : account.disabled() ? RefusalReason.ACCOUNT_DISABLED
                : activation == null ? RefusalReason.NO_ACTIVATION : waiting ? RefusalReason.LOCKED
                : expired ? RefusalReason.ACTIVATION_EXPIRED : RefusalReason.BAD_ACTIVATION);
        return new Check(null, new Result.Refused());
    }

    /**
     * Alerte si l'activation vient de l'administrateur qui a émis le code : une de ses sessions, ou son adresse.
     *
     * @return faux si l'alerte n'a pas pu être écrite (l'activation est alors refusée : jamais d'activation muette)
     */
    private boolean sameOriginReported(Verified v, Claim claim) {
        String admin = v.activation().createdBy().toString();
        boolean session = grants.openRefresh(claim.refreshToken())
                .filter(t -> t.tid().equals(v.tenant().toString()) && t.sub().toString().equals(admin)).isPresent();
        String origin = v.activation().originIp();
        boolean address = origin != null && origin.equals(throttle.pseudonym(ThrottleStore.Scope.IP,
                claim.clientIp()));
        if (!session && !address) {
            return true;
        }
        SafeLog.warn("Alerte de sécurité SAME_ORIGIN_ACTIVATION : compte={0} activé depuis {1} de l'administrateur {2}",
                v.account().id(), session ? "une session" : "l'adresse", admin);
        return Audit.record(audit.get(), AuditEvent.of(v.tenant(), AuditEventType.SAME_ORIGIN_ACTIVATION, "system",
                v.account().id() + (session ? ".ses" : ".ip"), AuditOutcome.SUCCESS,
                session ? "same_session" : "same_address", clock));
    }

    /** Mot de passe actuel, avec les compteurs du compte (les mêmes qu'à la connexion) ; null s'il est juste. */
    private RefusalReason checkCurrentPassword(Verified v, String password, Instant now) {
        byte[] input = PasswordPolicy.hashInput(password);
        if (input == null) {
            return RefusalReason.BAD_LENGTH;
        }
        try {
            boolean ok = hasher.verify(input, v.account().passwordPhc()).matches();
            if (ThrottlePolicy.waitRemaining(v.account().throttle(), now).isPresent()) {
                return RefusalReason.LOCKED;
            }
            if (!ok) {
                store.recordFailure(v.tenant(), v.account().id(), now);
                return RefusalReason.BAD_PASSWORD;
            }
            return null;
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    private OptionalLong step(Account account, byte[] pending, String totp, Instant now) {
        byte[] secret = cipher.open(account.id(), pending);
        try {
            return Totp.verify(secret, totp, now, account.totpLastStep());
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    private String hash(byte[] input) {
        try {
            return hasher.hash(input);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    private Result refused(Claim claim, Verified v, RefusalReason reason, Instant now) {
        throttle.failure(ThrottleStore.Scope.IP, claim.clientIp(), now);
        log(claim, v.account(), reason);
        return new Result.Refused();
    }

    private void log(Claim claim, Account account, RefusalReason reason) {
        refusals.refused(RefusalLog.Endpoint.ACTIVATION, reason, account == null ? null : account.tenant(),
                claim.tenant(), claim.login(), account == null ? null : account.id().toString(), claim.clientIp());
    }

    /** Clé du compteur d'activation ; le magasin n'en garde qu'un condensat à clé. */
    private static String key(Claim claim) {
        String login = claim.login() == null || claim.login().length() > 64 ? "" : claim.login();
        String tenant = claim.tenant() == null || claim.tenant().length() > 36 ? "" : claim.tenant();
        return "activation/" + tenant + "/" + login;
    }

    private PasswordPolicy policy() {
        PasswordPolicy p = policy;
        if (p == null) {
            p = PasswordPolicy.load();
            policy = p;
        }
        return p;
    }
}
