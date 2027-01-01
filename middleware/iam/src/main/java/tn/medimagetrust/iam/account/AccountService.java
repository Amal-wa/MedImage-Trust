package tn.medimagetrust.iam.account;

import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ClientAddress;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Gestion des comptes d'un établissement par son administrateur (CU09, SEC10). Le tenant vient toujours du jeton vérifié :
 * un compte d'un autre établissement est introuvable.
 *
 * <ul>
 *   <li><b>Aucun mot de passe n'est choisi ni vu ici.</b> Un compte est créé « à activer », avec un code à usage unique
 *       ({@link ActivationCode}, 24 heures). Le code est rendu une seule fois ; seul son condensat est gardé.</li>
 *   <li><b>Rôles.</b> Un administrateur n'a aucun autre rôle : il n'accède ni aux images, ni aux clés, ni au journal. Le rôle
 *       {@code service} n'est jamais donné ici, et un compte de service est introuvable.</li>
 *   <li><b>Son propre compte</b> : un administrateur ne le modifie pas. Il reste donc toujours un administrateur actif, et
 *       personne ne change seul ses propres droits.</li>
 *   <li><b>Droits relus.</b> L'administrateur est relu en base à chaque appel : désactivé ou privé de son rôle, son jeton
 *       encore valable ne suffit plus.</li>
 *   <li><b>Audit d'abord.</b> Chaque changement écrit ses événements avant d'agir ; journal indisponible : rien n'est changé.
 *       Un ajout ou un retrait de rôle a son propre événement {@code PRIVILEGE_CHANGE}. Les changements sensibles lèvent
 *       l'alerte A5 avec leur événement ({@code iam.audit.data.AccountAlerts}).</li>
 * </ul>
 */
public final class AccountService {

    /** Rôles attribuables, et leur code dans la ressource d'un événement {@code PRIVILEGE_CHANGE}. */
    private static final Map<String, String> ROLE_CODES = roleCodes();

    private static final Pattern LOGIN = Pattern.compile("[a-z0-9][a-z0-9._-]{2,63}");
    /** Même règle que la contrainte SQL de {@code account.etab}. */
    private static final Pattern UNIT = Pattern.compile("[A-Za-z0-9._:-]{1,32}");

    /** Cause d'un refus. */
    public enum Refusal {
        /** Identifiant de connexion déjà pris dans l'établissement. */
        LOGIN_TAKEN,
        /** Cumul de rôles interdit. */
        ROLES,
        /** Un administrateur agit sur son propre compte. */
        OWN_ACCOUNT,
        /** État du compte incompatible : désactivé, déjà activé, pas encore activé, ou modifié entre-temps. */
        STATE
    }

    /** Refus d'une opération, sans détail. */
    public static final class RefusedException extends Exception {
        private static final long serialVersionUID = 1L;
        private final Refusal refusal;

        RefusedException(Refusal refusal) {
            super("Opération refusée : " + refusal, null, false, false);
            this.refusal = refusal;
        }

        public Refusal refusal() {
            return refusal;
        }
    }

    /** Journal d'audit indisponible : rien n'est changé. */
    public static final class AuditUnavailableException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        AuditUnavailableException() {
            super("Journal d'audit indisponible", null, false, false);
        }
    }

    /** État d'un compte. */
    public enum State {
        TO_ACTIVATE("a_activer"), ACTIVE("actif"), DISABLED("desactive");

        private final String code;

        State(String code) {
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /**
     * Compte tel que l'administrateur le voit.
     *
     * @param codeExpiresAt échéance du code d'activation ouvert, ou null
     */
    public record View(UUID id, String login, List<String> roles, String etab, State state, Instant codeExpiresAt) {
    }

    /** Page de comptes ; {@code next} : identifiant à redonner pour la suite, ou null. */
    public record Page(List<View> accounts, String next) {
    }

    /** Compte et code d'activation, rendu une seule fois. */
    public record Issued(View account, String code) {
        /** Jamais le code. */
        @Override
        public String toString() {
            return "Issued[" + account.id() + "]";
        }
    }

    private final IamStore store;
    private final PasswordHasher hasher;
    private final ThrottleStore throttle;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;
    private final SecureRandom random;

    public AccountService(IamStore store, PasswordHasher hasher, ThrottleStore throttle,
                          Supplier<Optional<AuditSink>> audit, Clock clock, SecureRandom random) {
        this.store = Objects.requireNonNull(store, "store");
        this.hasher = Objects.requireNonNull(hasher, "hasher");
        this.throttle = Objects.requireNonNull(throttle, "throttle");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
    }

    private static Map<String, String> roleCodes() {
        Map<String, String> out = new LinkedHashMap<>();
        out.put(Roles.CLINICIEN, "cl");
        out.put(Roles.SPECIALISTE, "sp");
        out.put(Roles.CHERCHEUR, "ch");
        out.put(Roles.RESPONSABLE_SECURITE, "rs");
        out.put(Roles.ADMINISTRATEUR, "ad");
        return java.util.Collections.unmodifiableMap(out);
    }

    /** Code d'un rôle dans la ressource d'un événement ; {@code sv} pour le rôle de service, que seuls les outils donnent. */
    public static String roleCode(String role) {
        return Roles.SERVICE.equals(role) ? "sv" : Objects.requireNonNull(ROLE_CODES.get(role), "rôle");
    }

    /** Vrai si {@code login} a la forme d'un identifiant de connexion : la forme seulement, aucun compte n'est cherché. */
    public static boolean wellFormedLogin(String login) {
        return login != null && LOGIN.matcher(login).matches();
    }

    /** Vrai si {@code etab} a la forme d'une unité. */
    public static boolean wellFormedUnit(String etab) {
        return etab != null && UNIT.matcher(etab).matches();
    }

    /** Vrai si la liste contient au moins un rôle, tous attribuables et sans doublon. */
    public static boolean assignableRoles(List<String> roles) {
        return roles != null && !roles.isEmpty() && ROLE_CODES.keySet().containsAll(roles)
                && Set.copyOf(roles).size() == roles.size();
    }

    /** Règle de séparation des rôles : un administrateur n'a aucun autre rôle (aussi contrainte SQL de V11). */
    public static boolean compatible(List<String> roles) {
        return !roles.contains(Roles.ADMINISTRATEUR) || roles.size() == 1;
    }

    /** Page de comptes par identifiant ; vide si l'appelant n'est plus administrateur. */
    public Optional<Page> list(UUID tenant, UUID admin, PageRequest page) {
        if (administrator(tenant, admin).isEmpty()) {
            return Optional.empty();
        }
        List<Account> rows = store.listAccounts(tenant, page.after(), page.readLimit());
        List<Account> shown = rows.subList(0, Math.min(page.size(), rows.size()));
        Map<UUID, Instant> codes = new LinkedHashMap<>();
        for (Activation a : store.openActivations(tenant, shown.stream().map(Account::id).toList())) {
            codes.put(a.account(), a.expiresAt());
        }
        return Optional.of(new Page(shown.stream().map(a -> view(a, codes.get(a.id()))).toList(),
                rows.size() > shown.size() ? shown.getLast().login() : null));
    }

    /**
     * Compte « à activer » et son code.
     *
     * @param etab     unité, ou null : celle de l'administrateur
     * @param clientIp adresse de l'administrateur, ou null ; seul son pseudonyme est gardé
     */
    public Optional<Issued> create(UUID tenant, UUID admin, String login, List<String> roles, String etab,
                                   String clientIp) throws RefusedException {
        Optional<Account> administrator = administrator(tenant, admin);
        if (administrator.isEmpty()) {
            return Optional.empty();
        }
        String unit = etab == null ? administrator.get().etab() : etab;
        if (!wellFormedLogin(login) || !assignableRoles(roles) || !wellFormedUnit(unit)) {
            throw new IllegalArgumentException("Compte invalide");
        }
        if (!compatible(roles)) {
            throw new RefusedException(Refusal.ROLES);
        }
        if (store.findAccountByLogin(tenant, login).isPresent()) {
            throw new RefusedException(Refusal.LOGIN_TAKEN);
        }
        List<String> ordered = ordered(roles);
        UUID id = UUID.randomUUID();
        String code = ActivationCode.generate(random);
        Activation activation = activation(id, Activation.Purpose.CREATION, code, admin, clientIp);
        audited(tenant, admin, AuditEventType.ACCOUNT_ADMIN, id + ".new", "account_created");
        for (String role : ordered) {
            audited(tenant, admin, AuditEventType.PRIVILEGE_CHANGE, id + ".a" + ROLE_CODES.get(role), "role_added");
        }
        if (!store.createPendingAccount(tenant, login, ordered, unit, activation)) {
            throw new RefusedException(Refusal.LOGIN_TAKEN); // pris entre la lecture et l'écriture
        }
        return Optional.of(new Issued(new View(id, login, ordered, unit, State.TO_ACTIVATE,
                activation.expiresAt()), ActivationCode.display(code)));
    }

    /**
     * Change les rôles ou l'état d'un compte. Compte désactivé : plus aucune connexion ; toutes ses sessions sont fermées, et un
     * jeton d'accès déjà émis est refusé dès la requête suivante, par api comme par iam. Rôles changés : le jeton déjà émis
     * est refusé de même (version des rôles) ; le rafraîchissement suivant donne un jeton aux nouveaux rôles.
     *
     * @param roles  nouveaux rôles, ou null (inchangés)
     * @param active nouvel état, ou null (inchangé)
     */
    public Optional<View> update(UUID tenant, UUID admin, UUID id, List<String> roles, Boolean active)
            throws RefusedException {
        Optional<Account> found = target(tenant, admin, id);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        if (admin.equals(id)) {
            throw new RefusedException(Refusal.OWN_ACCOUNT);
        }
        if (roles != null && !assignableRoles(roles)) {
            throw new IllegalArgumentException("Rôles invalides");
        }
        Account account = found.get();
        List<String> next = roles == null ? account.roles() : ordered(roles);
        if (!compatible(next)) {
            throw new RefusedException(Refusal.ROLES);
        }
        boolean disabled = active == null ? account.disabled() : !active;
        List<String> added = next.stream().filter(r -> !account.roles().contains(r)).toList();
        List<String> removed = account.roles().stream().filter(r -> !next.contains(r)).toList();
        if (added.isEmpty() && removed.isEmpty() && disabled == account.disabled()) {
            return Optional.of(view(tenant, account));
        }
        for (String role : added) {
            audited(tenant, admin, AuditEventType.PRIVILEGE_CHANGE, id + ".a" + ROLE_CODES.get(role), "role_granted");
        }
        for (String role : removed) {
            audited(tenant, admin, AuditEventType.PRIVILEGE_CHANGE, id + ".r" + ROLE_CODES.get(role), "role_revoked");
        }
        if (disabled != account.disabled()) {
            audited(tenant, admin, AuditEventType.ACCOUNT_ADMIN, id + (disabled ? ".off" : ".on"),
                    disabled ? "account_disabled"
                            : next.contains(Roles.ADMINISTRATEUR) ? "admin_enabled" : "account_enabled");
        }
        if (!store.updateAccess(account, next, disabled, clock.instant())) {
            throw new RefusedException(Refusal.STATE); // modifié entre la lecture et l'écriture
        }
        return store.findAccount(tenant, id).map(a -> view(tenant, a));
    }

    /** Nouveau code d'un compte qui attend son activation ; l'ancien code ne sert plus. */
    public Optional<Issued> renewCode(UUID tenant, UUID admin, UUID id, String clientIp) throws RefusedException {
        return issue(tenant, admin, id, IamStore.Reset.NONE, clientIp);
    }

    /**
     * Second facteur réinitialisé (appareil perdu) : secret et codes de secours retirés, sessions fermées, code d'activation
     * émis. Le mot de passe est gardé et sera exigé à l'activation : le code seul ne donne pas le compte.
     */
    public Optional<Issued> resetSecondFactor(UUID tenant, UUID admin, UUID id, String clientIp) throws RefusedException {
        return issue(tenant, admin, id, IamStore.Reset.SECOND_FACTOR, clientIp);
    }

    /**
     * Mot de passe oublié : même compte, mot de passe et second facteur retirés, sessions fermées, code d'activation émis. Le
     * titulaire choisit un nouveau mot de passe et enrôle un nouveau second facteur. Ici, le code seul donne le compte : il se
     * remet en main propre, et une activation depuis le poste de l'administrateur lève une alerte ({@link ActivationService}).
     */
    public Optional<Issued> resetPassword(UUID tenant, UUID admin, UUID id, String clientIp) throws RefusedException {
        return issue(tenant, admin, id, IamStore.Reset.PASSWORD, clientIp);
    }

    /** Usage du nouveau code : celui du code encore ouvert, sinon d'après ce qu'il manque au compte. */
    private Activation.Purpose purpose(UUID tenant, Account account, IamStore.Reset reset) {
        return switch (reset) {
            case PASSWORD -> Activation.Purpose.PASSWORD;
            case SECOND_FACTOR -> Activation.Purpose.SECOND_FACTOR;
            case NONE -> account.passwordPhc() != null ? Activation.Purpose.SECOND_FACTOR
                    : store.openActivations(tenant, List.of(account.id())).stream().findFirst().map(Activation::purpose)
                            .filter(Activation.Purpose::newPassword).orElse(Activation.Purpose.CREATION);
        };
    }

    private Optional<Issued> issue(UUID tenant, UUID admin, UUID id, IamStore.Reset reset, String clientIp)
            throws RefusedException {
        Optional<Account> found = target(tenant, admin, id);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        if (admin.equals(id)) {
            throw new RefusedException(Refusal.OWN_ACCOUNT);
        }
        Account account = found.get();
        boolean allowed = switch (reset) {
            case NONE -> !account.activated();
            case SECOND_FACTOR -> account.activated();
            case PASSWORD -> account.passwordPhc() != null; // jamais choisi : le code se renouvelle
        };
        if (account.disabled() || !allowed) {
            throw new RefusedException(Refusal.STATE);
        }
        String code = ActivationCode.generate(random);
        Activation activation = activation(id, purpose(tenant, account, reset), code, admin, clientIp);
        switch (reset) {
            case NONE -> audited(tenant, admin, AuditEventType.ACCOUNT_ADMIN, id + ".cod", "activation_code_issued");
            case SECOND_FACTOR -> audited(tenant, admin, AuditEventType.ACCOUNT_ADMIN, id + ".mfa", "mfa_reset");
            case PASSWORD -> audited(tenant, admin, AuditEventType.ACCOUNT_ADMIN, id + ".pwd", "password_reset");
        }
        if (!store.issueActivation(tenant, activation, reset)) {
            throw new RefusedException(Refusal.STATE);
        }
        return store.findAccount(tenant, id)
                .map(a -> new Issued(view(a, activation.expiresAt()), ActivationCode.display(code)));
    }

    /** Vrai si l'appelant est toujours un administrateur actif de ce tenant. */
    public boolean isAdministrator(UUID tenant, UUID admin) {
        return administrator(tenant, admin).isPresent();
    }

    /** L'appelant, s'il est toujours un administrateur actif de ce tenant. */
    private Optional<Account> administrator(UUID tenant, UUID admin) {
        return store.findAccount(tenant, admin)
                .filter(a -> !a.disabled() && a.roles().contains(Roles.ADMINISTRATEUR));
    }

    /** Compte visé, si l'appelant est toujours administrateur ; un compte de service est introuvable. */
    private Optional<Account> target(UUID tenant, UUID admin, UUID id) {
        return administrator(tenant, admin).flatMap(a -> store.findAccount(tenant, id))
                .filter(a -> !a.roles().contains(Roles.SERVICE));
    }

    private Activation activation(UUID account, Activation.Purpose purpose, String code, UUID admin, String clientIp) {
        Instant now = clock.instant();
        return new Activation(UUID.randomUUID(), account, purpose, hasher.hash(ActivationCode.hashInput(code)), admin,
                now, now.plus(Activation.VALIDITY),
                clientIp == null || ClientAddress.UNKNOWN.equals(clientIp) ? null
                        : throttle.pseudonym(ThrottleStore.Scope.IP, clientIp));
    }

    private void audited(UUID tenant, UUID admin, AuditEventType type, String resource, String reason) {
        if (!Audit.record(audit.get(), AuditEvent.of(tenant, type, admin.toString(), resource, AuditOutcome.SUCCESS,
                reason, clock))) {
            throw new AuditUnavailableException();
        }
    }

    /** Rôles dans l'ordre de la liste des rôles : même contenu, même valeur en base. */
    private static List<String> ordered(List<String> roles) {
        List<String> out = new ArrayList<>(ROLE_CODES.keySet());
        out.retainAll(roles);
        return List.copyOf(out);
    }

    private View view(UUID tenant, Account a) {
        return view(a, store.openActivations(tenant, List.of(a.id())).stream().findFirst().map(Activation::expiresAt)
                .orElse(null));
    }

    private static View view(Account a, Instant codeExpiresAt) {
        State state = a.disabled() ? State.DISABLED : a.activated() ? State.ACTIVE : State.TO_ACTIVATE;
        return new View(a.id(), a.login(), a.roles(), a.etab(), state, state == State.TO_ACTIVATE ? codeExpiresAt : null);
    }
}
