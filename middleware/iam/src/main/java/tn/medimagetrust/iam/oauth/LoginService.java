package tn.medimagetrust.iam.oauth;

import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.iam.mfa.RecoveryCodes;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.MemoryThrottle;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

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
 * (sur une entrée factice si le compte n'existe pas), et un compte inconnu suit les mêmes compteurs (en mémoire, par
 * condensat de l'identifiant). Seul le ralentissement par IP a une réponse propre (429), qui ne dit rien d'un
 * compte.</p>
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

    private final IamStore store;
    private final PasswordHasher hasher;
    private final TotpSecretCipher cipher;
    private final MemoryThrottle ipThrottle;
    private final MemoryThrottle unknownThrottle;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;

    public LoginService(IamStore store, PasswordHasher hasher, TotpSecretCipher cipher,
                        MemoryThrottle ipThrottle, MemoryThrottle unknownThrottle,
                        Supplier<Optional<AuditSink>> audit, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.cipher = Objects.requireNonNull(cipher, "cipher");
        this.ipThrottle = Objects.requireNonNull(ipThrottle, "ipThrottle");
        this.unknownThrottle = Objects.requireNonNull(unknownThrottle, "unknownThrottle");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Connexion par identifiant.
     *
     * @param login          identifiant de connexion
     * @param password       mot de passe saisi (en clair, protégé par TLS)
     * @param totp           code TOTP à 6 chiffres, ou null
     * @param recoveryCode   code de secours, ou null (utilisé si {@code totp} est absent)
     * @param clientIp       adresse du client ({@code iam.throttle.ClientAddress})
     */
    public Result login(String login, String password, String totp, String recoveryCode, String clientIp) {
        Instant now = clock.instant();
        Optional<Duration> ipWait = ipThrottle.waitRemaining(clientIp, now);
        if (ipWait.isPresent()) {
            return new Result.IpThrottled(ipWait.get());
        }
        byte[] input = PasswordPolicy.hashInput(password);
        if (input == null) {
            return badLength(clientIp, now);
        }
        try {
            Optional<Account> account = login != null && LOGIN.matcher(login).matches()
                    ? store.findAccountByLogin(login) : Optional.empty();
            if (account.isEmpty()) {
                return unknown(login, clientIp, now);
            }
            return verify(account.get(), input, totp, recoveryCode, clientIp, now);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /** Ré-authentification d'un compte déjà identifié par son jeton ({@code POST /reauth}). */
    public Result reauthenticate(UUID accountId, String password, String totp, String recoveryCode,
                                 String clientIp) {
        Instant now = clock.instant();
        Optional<Duration> ipWait = ipThrottle.waitRemaining(clientIp, now);
        if (ipWait.isPresent()) {
            return new Result.IpThrottled(ipWait.get());
        }
        byte[] input = PasswordPolicy.hashInput(password);
        if (input == null) {
            return badLength(clientIp, now);
        }
        try {
            Optional<Account> account = store.findAccount(accountId);
            if (account.isEmpty()) {
                return unknown(accountId.toString(), clientIp, now);
            }
            return verify(account.get(), input, totp, recoveryCode, clientIp, now);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /** Longueur hors de 12 à 128 : refus générique, sans Argon2id ni recherche du compte ; échec pour l'IP. */
    private Result badLength(String clientIp, Instant now) {
        ipThrottle.failure(clientIp, now);
        record(AuditEventType.LOGIN_FAILURE, null, AuditOutcome.FAILURE, "bad_credentials");
        return new Result.Refused();
    }

    private Result unknown(String login, String clientIp, Instant now) {
        hasher.dummyVerify();
        String key = loginKey(login);
        if (unknownThrottle.waitRemaining(key, now).isEmpty()) {
            unknownThrottle.failure(key, now);
        }
        ipThrottle.failure(clientIp, now);
        record(AuditEventType.LOGIN_FAILURE, null, AuditOutcome.FAILURE, "bad_credentials");
        return new Result.Refused();
    }

    private Result verify(Account account, byte[] input, String totp, String recoveryCode, String clientIp,
                          Instant now) {
        boolean waiting = ThrottlePolicy.waitRemaining(account.throttle(), now).isPresent();
        PasswordHasher.Verification v = hasher.verify(input, account.passwordPhc());
        if (waiting) {
            ipThrottle.failure(clientIp, now);
            record(AuditEventType.LOGIN_FAILURE, account.id().toString(), AuditOutcome.FAILURE, "throttled");
            return new Result.Refused();
        }
        if (!v.matches()) {
            return failure(account, clientIp, now, AuditEventType.LOGIN_FAILURE, "bad_credentials");
        }
        List<String> amr = secondFactor(account, totp, recoveryCode, now);
        if (amr == null) {
            return failure(account, clientIp, now, AuditEventType.MFA_FAILURE, "mfa_refused");
        }
        if (v.needsRehash()) {
            // Paramètres stockés plus faibles que les paramètres courants : condensat recalculé (seul moment où le
            // serveur dispose du mot de passe).
            store.updatePassword(account.id(), hasher.hash(input));
        }
        store.saveThrottle(account.id(), ThrottlePolicy.onSuccess());
        ipThrottle.success(clientIp);
        boolean written = record(AuditEventType.LOGIN_SUCCESS, account.id().toString(), AuditOutcome.SUCCESS,
                "amr_" + String.join("_", amr));
        if (!written) {
            return new Result.Unavailable();
        }
        return new Result.Success(account, now, amr);
    }

    /** Second facteur : TOTP (avec anti-rejeu atomique) ou code de secours (usage unique) ; null si refusé. */
    private List<String> secondFactor(Account account, String totp, String recoveryCode, Instant now) {
        byte[] sealed = account.totpSecretEnc();
        if (sealed == null) {
            return null; // second facteur obligatoire pour tous les rôles
        }
        if (totp != null) {
            byte[] secret = cipher.open(account.id(), sealed);
            try {
                OptionalLong step = Totp.verify(secret, totp, now, account.totpLastStep());
                if (step.isEmpty()) {
                    return null;
                }
                boolean recorded = account.totpConfirmed()
                        ? store.advanceTotpStep(account.id(), step.getAsLong())
                        : store.confirmTotp(account.id(), step.getAsLong());
                return recorded ? AMR_TOTP : null;
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
        }
        String code = RecoveryCodes.canonical(recoveryCode);
        if (code == null || !account.totpConfirmed()) {
            return null;
        }
        byte[] codeInput = RecoveryCodes.hashInput(code);
        long matched = -1;
        for (IamStore.StoredRecoveryCode stored : store.unusedRecoveryCodes(account.id())) {
            if (hasher.verify(codeInput, stored.phc()).matches()) {
                matched = stored.id();
            }
        }
        return matched >= 0 && store.useRecoveryCode(matched, now) ? AMR_RECOVERY : null;
    }

    private Result failure(Account account, String clientIp, Instant now, AuditEventType type, String reason) {
        store.saveThrottle(account.id(), ThrottlePolicy.onFailure(account.throttle(), now));
        ipThrottle.failure(clientIp, now);
        record(type, account.id().toString(), AuditOutcome.FAILURE, reason);
        return new Result.Refused();
    }

    private boolean record(AuditEventType type, String actor, AuditOutcome outcome, String reason) {
        return Audit.record(audit.get(), AuditEvent.of(type, actor, null, outcome, reason, clock));
    }

    /** Clé de ralentissement d'un identifiant inconnu : SHA-256 hexadécimal (l'identifiant n'est pas gardé). */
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
