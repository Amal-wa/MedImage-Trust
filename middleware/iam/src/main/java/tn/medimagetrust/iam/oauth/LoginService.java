package tn.medimagetrust.iam.oauth;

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
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Vérification d'une connexion : mot de passe (reçu en clair sous TLS, NFKC puis Argon2id), second facteur (TOTP ou
 * code de secours), ralentissement par compte et par adresse IP, audit.
 *
 * <p><b>Longueur d'abord.</b> Un mot de passe hors de 12 à 128 points de code après NFKC
 * ({@link PasswordPolicy#hashInput}) est refusé <b>avant tout calcul</b> : ni recherche du compte, ni Argon2id. Aucun
 * mot de passe stocké n'a cette longueur (la politique l'a refusé à la création) : ce refus ne dépend que de la
 * saisie, jamais du compte, et ne révèle donc rien ; il compte comme un échec pour l'adresse IP.</p>
 *
 * <p><b>Aucune énumération de comptes.</b> Compte inconnu, mauvais mot de passe, compte en attente, TOTP faux ou
 * rejoué, second facteur absent : le résultat est le même {@link Result.Refused}, que l'appelant traduit en une seule
 * réponse. Pour une saisie de bonne longueur, chaque chemin calcule exactement un Argon2id avec les paramètres courants
 * (sur une entrée factice si le compte n'existe pas), et un compte inconnu suit les mêmes compteurs (en base, par
 * condensat de l'identifiant). Seul le ralentissement par IP a une réponse propre (429), qui ne dit rien d'un
 * compte.</p>
 *
 * <p><b>Sans état.</b> Tous les compteurs sont en base ({@link ThrottleStore} pour les adresses et les identifiants
 * inconnus, ligne du compte pour un compte existant), mis à jour atomiquement : deux instances voient les mêmes. L'essai est
 * compté <b>avant</b> la vérification, et la réussite l'efface : 5 essais au plus passent ensemble. Le dernier pas TOTP
 * accepté est une donnée du compte, en base.</p>
 *
 * <p><b>Décision à refus par défaut.</b> {@code decide} part d'un refus. Le compte est toujours cherché (un
 * identifiant absent ou mal formé cherche une valeur qu'aucun compte ne peut porter), Argon2id est toujours calculé
 * une fois (sur le condensat du compte, ou sur une entrée factice), et seul le chemin où la requête OAuth est
 * recevable, le compte n'est pas en attente, le mot de passe et le second facteur sont justes, passe à l'accord.
 * Aucun retour anticipé ne saute une vérification. Seuls deux refus précèdent tout calcul, parce qu'ils ne dépendent
 * que de la requête et protègent contre le déni de service : adresse IP ralentie (429), longueur hors de 12 à 128.</p>
 *
 * <p><b>Tenant déclaré.</b> La connexion porte le tenant choisi (paramètre {@code tenant} de {@code /oauth/authorize}).
 * Tenant absent, mal formé, inconnu, suspendu, ou plateforme : même chemin qu'un compte inconnu. Le compte est cherché
 * quand même, dans le tenant plateforme, où aucun compte ne peut exister (contrainte SQL) ; Argon2id est calculé sur
 * l'entrée factice, l'échec compte pour l'adresse IP et pour la paire « tenant déclaré, identifiant », et la réponse est
 * le même refus générique (aucune énumération des tenants). Un compte d'un autre tenant est introuvable : le compte
 * n'est cherché que dans le tenant déclaré. Le tenant d'une ré-authentification est le {@code tid} du jeton vérifié ;
 * suspendu, il est refusé de la même façon.</p>
 *
 * <p><b>Requête non recevable</b> (client, {@code redirect_uri} ou PKCE invalides, décidé par l'appelant) : même
 * calcul, refus générique, aucun second facteur consommé, aucun compteur du compte modifié ; échec pour l'adresse
 * IP.</p>
 *
 * <p><b>Second facteur obligatoire pour tous les rôles</b> (dossier v2.6, SEC02 : « mot de passe et second facteur
 * TOTP pour tous les rôles ») : un compte sans TOTP est refusé. Le TOTP est créé avec le compte ; la première
 * connexion le confirme par un premier code juste.</p>
 */
public final class LoginService {

    /** Résultat d'une vérification. */
    public sealed interface Result {
        /** Connexion acceptée ; {@code amr} selon RFC 8176. */
        record Success(Account account, Instant authTime, List<String> amr) implements Result {
        }

        /** Refus générique (toutes les causes). */
        record Refused() implements Result {
        }

        /** Trop d'échecs depuis cette adresse : réessayer après {@code retryAfter}. */
        record IpThrottled(Duration retryAfter) implements Result {
        }

        /** Journal d'audit indisponible : rien n'est accordé (503). */
        record Unavailable() implements Result {
        }
    }

    /** {@code amr} d'une connexion par mot de passe et TOTP (RFC 8176). */
    public static final List<String> AMR_TOTP = List.of("pwd", "otp", "mfa");
    /** {@code amr} d'une connexion par mot de passe et code de secours. */
    public static final List<String> AMR_RECOVERY = List.of("pwd", "mfa");

    private static final Pattern LOGIN = Pattern.compile("[a-z0-9][a-z0-9._-]{2,63}");
    /** Identifiant cherché quand la saisie est absente ou mal formée : aucun compte ne peut le porter (CHECK SQL). */
    private static final String NO_LOGIN = "";

    private final IamStore store;
    private final PasswordHasher hasher;
    private final TotpSecretCipher cipher;
    private final ThrottleStore throttle;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;
    private final RefusalLog refusals;

    public LoginService(IamStore store, PasswordHasher hasher, TotpSecretCipher cipher, ThrottleStore throttle,
                        Supplier<Optional<AuditSink>> audit, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.cipher = Objects.requireNonNull(cipher, "cipher");
        this.throttle = Objects.requireNonNull(throttle, "throttle");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.refusals = new RefusalLog(throttle, audit, clock);
    }

    /** Journal des refus (aussi utilisé par {@link OAuthService} et la couche HTTP). */
    public RefusalLog refusals() {
        return refusals;
    }

    /**
     * Connexion par identifiant, pour une requête recevable.
     *
     * @see #login(String, String, String, String, String, String, boolean)
     */
    public Result login(String tenant, String login, String password, String totp, String recoveryCode,
                        String clientIp) {
        return login(tenant, login, password, totp, recoveryCode, clientIp, true);
    }

    /**
     * Connexion par identifiant.
     *
     * @param tenant         tenant déclaré (identifiant canonique), tel que reçu
     * @param login          identifiant de connexion
     * @param password       mot de passe saisi (en clair, protégé par TLS)
     * @param totp           code TOTP à 6 chiffres, ou null
     * @param recoveryCode   code de secours, ou null (utilisé si {@code totp} est absent)
     * @param clientIp       adresse du client ({@code iam.throttle.ClientAddress})
     * @param admissible     vrai si la requête OAuth qui porte la connexion est valide (client, {@code redirect_uri},
     *                       PKCE) ; faux : même calcul, puis refus
     */
    public Result login(String tenant, String login, String password, String totp, String recoveryCode,
                        String clientIp, boolean admissible) {
        Instant now = clock.instant();
        Attempt attempt = new Attempt(RefusalLog.Endpoint.AUTHORIZE, tenant, login, clientIp);
        Optional<Duration> ipWait = throttle.waitRemaining(ThrottleStore.Scope.IP, clientIp, now);
        if (ipWait.isPresent()) {
            refusals.refused(attempt.endpoint(), RefusalReason.THROTTLED, null, tenant, login, null, clientIp);
            return new Result.IpThrottled(ipWait.get()); // avant tout calcul : protection contre le déni de service
        }
        byte[] input = PasswordPolicy.hashInput(password);
        if (input == null) {
            return badLength(attempt, now); // ne dépend que de la saisie : refus sans Argon2id (décision documentée)
        }
        try {
            Optional<UUID> declared = TenantIds.parse(tenant);
            Optional<IamStore.TenantInfo> info = declared.filter(t -> !TenantIds.PLATFORM.equals(t))
                    .flatMap(store::findTenant);
            Optional<UUID> known = info.filter(IamStore.TenantInfo::active).map(IamStore.TenantInfo::id);
            // Raison du journal seulement : inconnu (absent, mal formé, plateforme) ou suspendu ; même chemin ensuite.
            RefusalReason tenantRefusal = known.isPresent() ? null
                    : info.isPresent() ? RefusalReason.TENANT_SUSPENDED : RefusalReason.TENANT_UNKNOWN;
            // Tenant refusé : recherche dans la plateforme, où aucun compte n'existe (même chemin qu'un compte inconnu).
            UUID searched = known.orElse(TenantIds.PLATFORM);
            String wellFormed = login != null && LOGIN.matcher(login).matches() ? login : NO_LOGIN;
            Optional<Account> account = store.findAccountByLogin(searched, wellFormed); // toujours cherché
            return decide(searched, account, String.valueOf(tenant) + "/" + login, input, totp, recoveryCode,
                    clientIp, now, admissible, attempt, tenantRefusal);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /** Contexte d'une tentative, pour le journal des refus (jamais de mot de passe ni de code). */
    private record Attempt(RefusalLog.Endpoint endpoint, String declaredTenant, String login, String clientIp) {
    }

    /**
     * Ré-authentification d'un compte déjà identifié par son jeton ({@code POST /reauth}).
     *
     * @param tenant tenant du jeton vérifié ({@code tid})
     */
    public Result reauthenticate(UUID tenant, UUID accountId, String password, String totp, String recoveryCode,
                                 String clientIp) {
        Instant now = clock.instant();
        Attempt attempt = new Attempt(RefusalLog.Endpoint.REAUTH, String.valueOf(tenant), null, clientIp);
        Optional<Duration> ipWait = throttle.waitRemaining(ThrottleStore.Scope.IP, clientIp, now);
        if (ipWait.isPresent()) {
            refusals.refused(attempt.endpoint(), RefusalReason.THROTTLED, null, attempt.declaredTenant(), null,
                    String.valueOf(accountId), clientIp);
            return new Result.IpThrottled(ipWait.get());
        }
        byte[] input = PasswordPolicy.hashInput(password);
        if (input == null) {
            return badLength(attempt, now);
        }
        try {
            Optional<UUID> known = activeTenant(Optional.ofNullable(tenant));
            RefusalReason tenantRefusal = known.isPresent() ? null : RefusalReason.TENANT_SUSPENDED;
            UUID searched = known.orElse(TenantIds.PLATFORM);
            Optional<Account> account = store.findAccount(searched, accountId);
            return decide(searched, account, tenant + "/" + accountId, input, totp, recoveryCode, clientIp, now,
                    true, attempt, tenantRefusal);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /** Tenant du registre, s'il existe et est actif ; vide sinon (inconnu, suspendu, plateforme, absent). */
    private Optional<UUID> activeTenant(Optional<UUID> declared) {
        return declared.filter(t -> !TenantIds.PLATFORM.equals(t))
                .flatMap(store::findTenant)
                .filter(IamStore.TenantInfo::active)
                .map(IamStore.TenantInfo::id);
    }

    /** Longueur hors de 12 à 128 : refus générique, sans Argon2id ni recherche du compte ; échec pour l'IP. */
    private Result badLength(Attempt attempt, Instant now) {
        throttle.failure(ThrottleStore.Scope.IP, attempt.clientIp(), now);
        refusals.refused(attempt.endpoint(), RefusalReason.BAD_LENGTH, null, attempt.declaredTenant(), attempt.login(),
                null, attempt.clientIp());
        return new Result.Refused();
    }

    /**
     * Décision unique, à refus par défaut. Toutes les vérifications sont faites (Argon2id une fois, sur le compte ou
     * sur une entrée factice) ; seul le chemin où tout est valide passe à l'accord. Un refus écrit sa raison précise
     * ({@link RefusalLog} : journal et audit), jamais renvoyée au client.
     */
    private Result decide(UUID tenant, Optional<Account> found, String login, byte[] input, String totp,
                          String recoveryCode, String clientIp, Instant now, boolean admissible, Attempt attempt,
                          RefusalReason tenantRefusal) {
        // Un compte d'un autre tenant ne peut pas être rendu par le magasin ; contrôle redondant, à refus.
        Account account = found.filter(a -> a.tenant().equals(tenant)).orElse(null);
        // L'essai est pris avant toute vérification, compte connu ou non : des essais simultanés ne dépassent pas la limite.
        boolean waiting = admissible && !(account != null ? store.takeAttempt(tenant, account.id(), now)
                : throttle.takeAttempt(ThrottleStore.Scope.LOGIN, loginKey(login), now));
        // Un seul Argon2id : PHC du compte, ou PHC nul (compte inconnu) qui calcule l'entrée factice au même coût.
        PasswordHasher.Verification v = hasher.verify(input, account == null ? null : account.passwordPhc());
        boolean passwordOk = account != null && v.matches();
        boolean disabled = account != null && account.disabled();
        boolean eligible = admissible && passwordOk && !waiting && !disabled;
        // Second facteur seulement pour une requête recevable avec le bon mot de passe : rien n'est consommé sinon.
        SecondFactor second = eligible ? secondFactor(account, totp, recoveryCode, now) : null;
        boolean granted = eligible && second.amr() != null;

        Result decision = new Result.Refused(); // par défaut : refus
        if (granted) {
            List<String> amr = second.amr();
            if (v.needsRehash()) {
                // Paramètres stockés plus faibles que les paramètres courants : condensat recalculé (seul moment où
                // le serveur dispose du mot de passe).
                store.updatePassword(tenant, account.id(), hasher.hash(input));
            }
            store.saveThrottle(tenant, account.id(), ThrottlePolicy.onSuccess());
            throttle.success(ThrottleStore.Scope.IP, clientIp);
            boolean written = record(tenant, AuditEventType.LOGIN_SUCCESS, account.id().toString(), AuditOutcome.SUCCESS,
                    "amr_" + String.join("_", amr));
            decision = written && watched(tenant, account, clientIp, now) ? new Result.Success(account, now, amr)
                    : new Result.Unavailable();
        } else {
            throttle.failure(ThrottleStore.Scope.IP, clientIp, now);
            String actor = account == null ? null : account.id().toString();
            RefusalReason reason;
            if (!admissible) {
                reason = RefusalReason.BAD_REQUEST;
            } else if (account == null) {
                reason = tenantRefusal != null ? tenantRefusal : RefusalReason.UNKNOWN_LOGIN;
            } else if (disabled) {
                reason = RefusalReason.ACCOUNT_DISABLED;
            } else if (waiting) {
                reason = RefusalReason.LOCKED;
            } else if (!passwordOk) {
                // Compte à activer (aucun mot de passe) : même calcul et même réponse, seule la raison écrite change.
                reason = account.passwordPhc() == null ? RefusalReason.ACCOUNT_PENDING : RefusalReason.BAD_PASSWORD;
            } else {
                reason = second.refusal();
            }
            UUID chain = account == null ? null : tenant;
            refusals.refused(attempt.endpoint(), reason, chain, attempt.declaredTenant(), attempt.login(), actor,
                    clientIp, account == null ? attempt.login() : account.login());
        }
        return decision;
    }

    /** Alerte due si cette réussite suit une série de refus. Impossible à écrire : la connexion n'est pas accordée. */
    private boolean watched(UUID tenant, Account account, String clientIp, Instant now) {
        try {
            throttle.succeeded(tenant, account.login(), account.id().toString(), clientIp, now);
            return true;
        } catch (RuntimeException e) {
            SafeLog.errorWithCause("Alertes sur les connexions indisponibles : connexion refusée", e);
            return false;
        }
    }

    /** Résultat du second facteur : {@code amr} si accepté, sinon la raison du refus. */
    private record SecondFactor(List<String> amr, RefusalReason refusal) {
        static SecondFactor refused(RefusalReason reason) {
            return new SecondFactor(null, reason);
        }
    }

    /** Second facteur : TOTP (avec anti-rejeu atomique) ou code de secours (usage unique). */
    private SecondFactor secondFactor(Account account, String totp, String recoveryCode, Instant now) {
        byte[] sealed = account.totpSecretEnc();
        if (sealed == null) {
            return SecondFactor.refused(RefusalReason.ACCOUNT_PENDING); // second facteur obligatoire pour tous
        }
        if (totp != null) {
            byte[] secret = cipher.open(account.id(), sealed);
            try {
                OptionalLong step = Totp.verify(secret, totp, now, account.totpLastStep());
                if (step.isEmpty()) {
                    // Raison du journal : le même code est-il juste sans l'anti-rejeu ? Alors c'est un rejeu.
                    boolean replay = Totp.verify(secret, totp, now, -1).isPresent();
                    return SecondFactor.refused(replay ? RefusalReason.TOTP_REPLAY : RefusalReason.BAD_TOTP);
                }
                boolean recorded = account.totpConfirmed()
                        ? store.advanceTotpStep(account.tenant(), account.id(), step.getAsLong())
                        : store.confirmTotp(account.tenant(), account.id(), step.getAsLong());
                return recorded ? new SecondFactor(AMR_TOTP, null) : SecondFactor.refused(RefusalReason.TOTP_REPLAY);
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
        }
        if (!account.totpConfirmed()) {
            // Première connexion : seul un code TOTP juste confirme le secret ; un code de secours n'y suffit pas.
            return SecondFactor.refused(recoveryCode == null ? RefusalReason.ACCOUNT_PENDING
                    : RefusalReason.RECOVERY_ON_PENDING);
        }
        String code = RecoveryCodes.canonical(recoveryCode);
        if (code == null) {
            return SecondFactor.refused(RefusalReason.BAD_RECOVERY);
        }
        byte[] codeInput = RecoveryCodes.hashInput(code);
        long matched = -1;
        for (IamStore.StoredRecoveryCode stored : store.unusedRecoveryCodes(account.tenant(), account.id())) {
            if (hasher.verify(codeInput, stored.phc()).matches()) {
                matched = stored.id();
            }
        }
        boolean used = matched >= 0 && store.useRecoveryCode(account.tenant(), matched, now);
        return used ? new SecondFactor(AMR_RECOVERY, null) : SecondFactor.refused(RefusalReason.BAD_RECOVERY);
    }

    /** Événement dans la chaîne du tenant (plateforme si le tenant déclaré a été refusé). */
    private boolean record(UUID tenant, AuditEventType type, String actor, AuditOutcome outcome, String reason) {
        return Audit.record(audit.get(), AuditEvent.of(tenant, type, actor, null, outcome, reason, clock));
    }

    /**
     * Clé de ralentissement d'un identifiant inconnu : SHA-256 hexadécimal de « tenant déclaré/identifiant »
     * (ni l'un ni l'autre n'est gardé).
     */
    private static String loginKey(String login) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256")
                    .digest(String.valueOf(login).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(h);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible");
        }
    }
}
