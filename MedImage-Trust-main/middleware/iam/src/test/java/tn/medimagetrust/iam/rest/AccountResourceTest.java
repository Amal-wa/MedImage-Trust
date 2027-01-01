package tn.medimagetrust.iam.rest;

import jakarta.json.JsonObject;
import jakarta.json.JsonString;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.iam.account.AccountService;
import tn.medimagetrust.iam.account.PageRequest;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.LogCapture;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Comptes gérés par l'administrateur : droits, séparation des rôles, cloisonnement, audit d'abord, code montré une fois. */
@Tag("SEC10")
@DisplayName("/admin/comptes : administrateur seul, séparation des rôles, audit d'abord")
class AccountResourceTest {

    private static final String PATH = "/admin/comptes";
    private static final String CODE = "[A-HJKMNP-Z2-9]{4}(-[A-HJKMNP-Z2-9]{4}){3}";

    private IamFixture f;
    private AccountApi api;
    private IamFixture.TestAccount admin;
    private IamFixture.TestAccount alice;

    @BeforeEach
    void setUp() {
        f = new IamFixture(new PasswordHasher.Params(1024, 1, 1));
        api = new AccountApi(f);
        admin = f.createAccount("admin-h1", List.of(Roles.ADMINISTRATEUR));
        alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        asAdmin();
    }

    private void asAdmin() {
        api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR);
    }

    private static String creation(String login, String... roles) {
        return "{\"identifiant\":\"" + login + "\",\"roles\":[\"" + String.join("\",\"", roles) + "\"]}";
    }

    private static String target(UUID id, String suffix) {
        return PATH + "/" + id + suffix;
    }

    private List<String[]> operations(UUID id) {
        return List.of(new String[] {"GET", PATH, null},
                new String[] {"POST", PATH, creation("nouveau-h1", Roles.CLINICIEN)},
                new String[] {"PATCH", target(id, ""), "{\"actif\":false}"},
                new String[] {"POST", target(id, "/activation"), null},
                new String[] {"POST", target(id, "/second-facteur"), null},
                new String[] {"POST", target(id, "/mot-de-passe"), null});
    }

    private List<AuditEvent> since(int start) {
        return new ArrayList<>(f.audit.events.subList(start, f.audit.events.size()));
    }

    @Test
    @DisplayName("Autre rôle : même 404 qu'une ressource inexistante, un ACCESS_DENIED par appel, rien n'est changé")
    void otherRolesRefused() {
        String unknown = api.get("/inexistant").body();
        for (String role : new TreeSet<>(Roles.ALL)) {
            if (role.equals(Roles.ADMINISTRATEUR)) {
                continue;
            }
            api.as(f.tenant, alice.id(), role);
            for (String[] o : operations(admin.id())) {
                int start = f.audit.events.size();
                AccountApi.Answer a = api.call(o[0], o[1], o[2]);
                assertEquals(404, a.status(), role + " " + o[0] + " " + o[1]);
                assertEquals(unknown, a.body(), "corps identique");
                List<AuditEvent> events = since(start);
                assertEquals(1, events.size());
                assertEquals(AuditEventType.ACCESS_DENIED, events.getFirst().type());
                assertEquals("role_denied", events.getFirst().reason());
                assertEquals(alice.id().toString(), events.getFirst().actor());
            }
        }
        assertTrue(f.store.findAccountByLogin(f.tenant, "nouveau-h1").isEmpty());
        assertFalse(f.store.findAccount(f.tenant, admin.id()).orElseThrow().disabled());
    }

    @Test
    @DisplayName("Sans jeton : 401, sans événement")
    void anonymousRefused() {
        api.anonymous();
        int start = f.audit.events.size();
        for (String[] o : operations(alice.id())) {
            AccountApi.Answer a = api.call(o[0], o[1], o[2]);
            assertEquals(401, a.status(), o[0] + " " + o[1]);
            assertEquals("Bearer", a.challenge());
        }
        assertEquals(start, f.audit.events.size());
    }

    @Test
    @DisplayName("Authentification de plus de 5 minutes : toute écriture refusée (401), lecture permise")
    void writesNeedRecentAuthentication() {
        api.as(f.tenant, admin.id(), f.clock.instant().minusSeconds(301), Roles.ADMINISTRATEUR);
        for (String[] o : operations(alice.id())) {
            AccountApi.Answer a = api.call(o[0], o[1], o[2]);
            assertEquals(o[0].equals("GET") ? 200 : 401, a.status(), o[0] + " " + o[1]);
            if (a.status() == 401) {
                assertTrue(a.challenge().contains("insufficient_user_authentication"));
            }
        }
        assertFalse(f.store.findAccount(f.tenant, alice.id()).orElseThrow().disabled());
        assertTrue(f.store.findAccountByLogin(f.tenant, "nouveau-h1").isEmpty());
    }

    @Test
    @DisplayName("Jeton encore valable, mais administrateur désactivé ou privé de son rôle : 404, rien n'est changé")
    void administratorIsReadAgain() {
        f.store.setDisabled(f.tenant, admin.id(), true, f.clock.instant());
        for (String[] o : operations(alice.id())) {
            assertEquals(404, api.call(o[0], o[1], o[2]).status(), "désactivé : " + o[0] + " " + o[1]);
        }
        f.store.setDisabled(f.tenant, admin.id(), false, f.clock.instant());
        Account a = f.store.findAccount(f.tenant, admin.id()).orElseThrow();
        assertTrue(f.store.updateAccess(a, List.of(Roles.CLINICIEN), false, f.clock.instant()));
        for (String[] o : operations(alice.id())) {
            assertEquals(404, api.call(o[0], o[1], o[2]).status(), "rôle retiré : " + o[0] + " " + o[1]);
        }
        assertFalse(f.store.findAccount(f.tenant, alice.id()).orElseThrow().disabled());
        assertTrue(f.store.findAccountByLogin(f.tenant, "nouveau-h1").isEmpty());
    }

    /** Mêmes opérations, avec des valeurs du client de toutes formes : absentes, mal formées, hors bornes, en trop. */
    private List<String[]> anyClientValue(UUID id) {
        List<String[]> out = new ArrayList<>(operations(id));
        for (String q : List.of("", "?curseur=", "?curseur=A%20B", "?curseur=alice-h1", "?taille=0", "?taille=2147483647",
                "?taille=x&curseur=%00", "?admin=true&role=administrateur")) {
            out.add(new String[] {"GET", PATH + q, null});
        }
        for (String body : List.of("", "{}", "[]", "pas du json", "x".repeat(5000),
                "{\"identifiant\":\"nouveau-h1\",\"roles\":[\"administrateur\"],\"tenant\":\"" + f.tenant + "\"}",
                "{\"roles\":[\"administrateur\",\"clinicien\"]}", "{\"actif\":null}", "{\"actif\":false,\"force\":true}")) {
            out.add(new String[] {"POST", PATH, body});
            out.add(new String[] {"PATCH", target(id, ""), body});
            out.add(new String[] {"PATCH", PATH + "/x", body});
        }
        for (String suffix : List.of("/activation", "/second-facteur", "/mot-de-passe")) {
            out.add(new String[] {"POST", PATH + "/x" + suffix, null});
            out.add(new String[] {"POST", target(id, suffix) + "?force=true", "{\"force\":true}"});
        }
        return out;
    }

    /** Aucune valeur du client ne change le refus : même statut, même corps, ni événement de changement, ni compte modifié. */
    private void alwaysRefused(int status, String why, boolean reads) {
        Account before = f.store.findAccount(f.tenant, alice.id()).orElseThrow();
        String body = null;
        for (String[] o : anyClientValue(alice.id())) {
            if (!reads && o[0].equals("GET")) {
                continue;
            }
            int start = f.audit.events.size();
            AccountApi.Answer a = api.call(o[0], o[1], o[2]);
            String call = why + " : " + o[0] + " " + o[1] + " " + (o[2] == null || o[2].length() > 90 ? "" : o[2]);
            assertEquals(status, a.status(), call);
            body = body == null ? a.body() : body;
            assertEquals(body, a.body(), call);
            assertTrue(since(start).stream().noneMatch(e -> e.type() == AuditEventType.ACCOUNT_ADMIN
                    || e.type() == AuditEventType.PRIVILEGE_CHANGE), call);
        }
        assertEquals(before, f.store.findAccount(f.tenant, alice.id()).orElseThrow(), why);
        assertTrue(f.store.findAccountByLogin(f.tenant, "nouveau-h1").isEmpty(), why);
    }

    @Test
    @Tag("SEC01")
    @DisplayName("Contournement tenté : aucune valeur du client (paramètre, corps, identifiant) n'évite le rôle, le tenant, la "
            + "ré-authentification ni la relecture de l'administrateur")
    void clientValuesNeverSkipAuthorization() {
        api.anonymous();
        alwaysRefused(401, "sans jeton", true);
        api.as(f.tenant, alice.id(), Roles.CLINICIEN);
        alwaysRefused(404, "autre rôle", true);
        api.as(f.tenant, alice.id(), Roles.ADMINISTRATEUR);
        alwaysRefused(404, "rôle du jeton absent en base", true);
        api.as(f.newTenant("hopital-h2"), admin.id(), Roles.ADMINISTRATEUR);
        alwaysRefused(404, "autre tenant", true);
        api.as(f.tenant, admin.id(), f.clock.instant().minusSeconds(301), Roles.ADMINISTRATEUR);
        alwaysRefused(401, "authentification ancienne", false);
        asAdmin();
        f.store.setDisabled(f.tenant, admin.id(), true, f.clock.instant());
        alwaysRefused(404, "administrateur désactivé", true);
        f.store.setDisabled(f.tenant, admin.id(), false, f.clock.instant());
        assertTrue(f.store.updateAccess(f.store.findAccount(f.tenant, admin.id()).orElseThrow(), List.of(Roles.CLINICIEN),
                false, f.clock.instant()));
        alwaysRefused(404, "rôle retiré", true);
    }

    @Test
    @DisplayName("Création : compte à activer sans mot de passe ni second facteur, code montré une fois, événements d'audit")
    void createAccount() {
        int start = f.audit.events.size();
        AccountApi.Answer a;
        try (LogCapture log = new LogCapture()) {
            a = api.post(PATH, creation("bob-h1", Roles.SPECIALISTE, Roles.CLINICIEN));
            assertEquals(201, a.status(), a.body());
            String code = a.json().getString("codeActivation");
            assertFalse(String.join("\n", log.lines()).contains(code), "code dans le journal");
            assertFalse(String.join("\n", log.lines()).contains(code.replace("-", "")), "code dans le journal");
        }
        assertEquals("no-store", a.cacheControl());
        assertTrue(a.json().getString("codeActivation").matches(CODE));
        assertEquals(f.clock.instant().plus(Duration.ofHours(24)).toString(), a.json().getString("expireLe"));
        JsonObject compte = a.json().getJsonObject("compte");
        assertEquals("a_activer", compte.getString("etat"));
        assertTrue(compte.getBoolean("actif"));
        assertEquals("H1", compte.getString("etab"), "unité de l'administrateur");
        assertEquals(List.of(Roles.CLINICIEN, Roles.SPECIALISTE), compte.getJsonArray("roles")
                .getValuesAs(JsonString::getString), "ordre fixe");

        Account created = f.store.findAccountByLogin(f.tenant, "bob-h1").orElseThrow();
        assertNull(created.passwordPhc());
        assertNull(created.totpSecretEnc());
        assertFalse(created.activated());
        String phc = f.store.openActivations(f.tenant, List.of(created.id())).getFirst().codePhc();
        assertTrue(phc.startsWith("$argon2id$"), "condensat seulement");

        List<AuditEvent> events = since(start);
        assertEquals(List.of("account_created", "role_added", "role_added"),
                events.stream().map(AuditEvent::reason).toList());
        assertEquals(created.id() + ".new", events.getFirst().resource());
        assertEquals(AuditEventType.ACCOUNT_ADMIN, events.getFirst().type());
        assertEquals(List.of(created.id() + ".acl", created.id() + ".asp"),
                events.subList(1, 3).stream().map(AuditEvent::resource).toList());
        assertTrue(events.subList(1, 3).stream().allMatch(e -> e.type() == AuditEventType.PRIVILEGE_CHANGE));
        assertTrue(events.stream().allMatch(e -> e.actor().equals(admin.id().toString()) && e.tenant().equals(f.tenant)));
        assertFalse(api.get(PATH).body().contains("codeActivation"), "jamais montré de nouveau");
    }

    @Test
    @DisplayName("Création refusée : cumul avec administrateur, rôle service, rôle inconnu ou en double, identifiant pris, "
            + "champs de trop ; rien n'est créé ni audité")
    void creationRefused() {
        int start = f.audit.events.size();
        AccountApi.Answer mix = api.post(PATH, creation("mixte-h1", Roles.ADMINISTRATEUR, Roles.RESPONSABLE_SECURITE));
        assertEquals(409, mix.status());
        assertEquals("urn:medimage:problem:role-combination-forbidden", mix.type());
        assertEquals(409, api.post(PATH, creation("mixte-h1", Roles.CLINICIEN, Roles.ADMINISTRATEUR)).status());
        AccountApi.Answer taken = api.post(PATH, creation("alice-h1", Roles.CLINICIEN));
        assertEquals(409, taken.status());
        assertEquals("urn:medimage:problem:login-taken", taken.type());
        for (String body : List.of(creation("robot-h1", Roles.SERVICE), creation("robot-h1", "visiteur"),
                creation("robot-h1", Roles.CLINICIEN, Roles.CLINICIEN), creation("Robot H1", Roles.CLINICIEN),
                creation("ab", Roles.CLINICIEN), "{\"identifiant\":\"robot-h1\",\"roles\":[]}",
                "{\"identifiant\":\"robot-h1\"}", "{}", "[]", "", "pas du json",
                "{\"identifiant\":\"robot-h1\",\"roles\":[\"clinicien\"],\"motDePasse\":\"x\"}",
                "{\"identifiant\":\"robot-h1\",\"roles\":[\"clinicien\"],\"tenant\":\"" + UUID.randomUUID() + "\"}",
                creation("robot-h1", "x".repeat(2000)))) {
            assertEquals(400, api.post(PATH, body).status(), body.length() > 80 ? "corps trop long" : body);
        }
        assertTrue(f.store.findAccountByLogin(f.tenant, "mixte-h1").isEmpty());
        assertTrue(f.store.findAccountByLogin(f.tenant, "robot-h1").isEmpty());
        assertEquals(start, f.audit.events.size());
    }

    @Test
    @DisplayName("Autre établissement, compte de service, identifiant inconnu ou mal formé : 404 ; liste cloisonnée")
    void isolation() {
        UUID other = f.newTenant("hopital-h2");
        IamFixture.TestAccount mallory = f.createAccount(other, "mallory-h2", List.of(Roles.CLINICIEN));
        IamFixture.TestAccount robot = f.createAccount("robot-h1", List.of(Roles.SERVICE));
        int start = f.audit.events.size();
        for (String id : List.of(mallory.id().toString(), robot.id().toString(), UUID.randomUUID().toString(), "x",
                alice.id().toString().toUpperCase(java.util.Locale.ROOT))) {
            assertEquals(404, api.call("PATCH", PATH + "/" + id, "{\"actif\":false}").status(), id);
            assertEquals(404, api.post(PATH + "/" + id + "/activation", null).status(), id);
            assertEquals(404, api.post(PATH + "/" + id + "/second-facteur", null).status(), id);
            assertEquals(404, api.post(PATH + "/" + id + "/mot-de-passe", null).status(), id);
        }
        assertEquals(start, f.audit.events.size());
        assertFalse(f.store.findAccount(other, mallory.id()).orElseThrow().disabled());
        String list = api.get(PATH).body();
        assertTrue(list.contains("alice-h1"));
        assertFalse(list.contains("mallory-h2"));
        assertFalse(list.contains("robot-h1"));
        // Même administrateur, jeton d'un autre établissement : son compte n'y existe pas.
        api.as(other, admin.id(), Roles.ADMINISTRATEUR);
        assertEquals(404, api.get(PATH).status());
    }

    @Test
    @DisplayName("Son propre compte : toute modification refusée (409)")
    void ownAccount() {
        int start = f.audit.events.size();
        for (AccountApi.Answer a : List.of(api.call("PATCH", target(admin.id(), ""), "{\"actif\":false}"),
                api.call("PATCH", target(admin.id(), ""), "{\"roles\":[\"clinicien\"]}"),
                api.call("PATCH", target(admin.id(), ""), "{\"roles\":[\"inconnu\"]}"),
                api.post(target(admin.id(), "/second-facteur"), null), api.post(target(admin.id(), "/activation"), null),
                api.post(target(admin.id(), "/mot-de-passe"), null))) {
            assertEquals(409, a.status());
            assertEquals("urn:medimage:problem:own-account", a.type());
        }
        assertEquals(start, f.audit.events.size());
    }

    @Test
    @DisplayName("Rôles et état : événements séparés pour chaque rôle ajouté ou retiré ; sans changement, aucun événement")
    void updateAccess() {
        int start = f.audit.events.size();
        AccountApi.Answer a = api.call("PATCH", target(alice.id(), ""),
                "{\"roles\":[\"chercheur\",\"responsable_securite\"],\"actif\":false}");
        assertEquals(200, a.status(), a.body());
        assertEquals("desactive", a.json().getString("etat"));
        assertFalse(a.json().getBoolean("actif"));
        assertEquals(List.of(alice.id() + ".ach", alice.id() + ".ars", alice.id() + ".rcl", alice.id() + ".off"),
                since(start).stream().map(AuditEvent::resource).toList());
        int before = f.audit.events.size();
        assertEquals(200, api.call("PATCH", target(alice.id(), ""), "{\"actif\":false}").status());
        assertEquals(before, f.audit.events.size(), "déjà désactivé");
        assertEquals(409, api.call("PATCH", target(alice.id(), ""), "{\"roles\":[\"administrateur\",\"chercheur\"]}")
                .status());
        for (String body : List.of("{}", "{\"actif\":\"false\"}", "{\"actif\":null}", "{\"roles\":[]}",
                "{\"roles\":[\"service\"]}", "{\"etab\":\"H9\"}", "{\"actif\":true,\"identifiant\":\"x\"}")) {
            assertEquals(400, api.call("PATCH", target(alice.id(), ""), body).status(), body);
        }
        assertTrue(f.store.findAccount(f.tenant, alice.id()).orElseThrow().disabled());
        assertEquals("actif", api.call("PATCH", target(alice.id(), ""), "{\"actif\":true}").json().getString("etat"));
    }

    @Test
    @DisplayName("Journal d'audit indisponible : 503, rien n'est changé")
    void auditFirst() {
        f.audit.fail = true;
        assertEquals(503, api.post(PATH, creation("bob-h1", Roles.CLINICIEN)).status());
        assertEquals(503, api.call("PATCH", target(alice.id(), ""), "{\"actif\":false}").status());
        assertEquals(503, api.post(target(alice.id(), "/second-facteur"), null).status());
        assertEquals(503, api.post(target(alice.id(), "/mot-de-passe"), null).status());
        assertTrue(f.store.findAccountByLogin(f.tenant, "bob-h1").isEmpty());
        Account a = f.store.findAccount(f.tenant, alice.id()).orElseThrow();
        assertFalse(a.disabled());
        assertTrue(a.activated());
    }

    @Test
    @DisplayName("Code et second facteur selon l'état : nouveau code pour un compte à activer, réinitialisation pour un compte "
            + "actif, aucun des deux pour un compte désactivé (409)")
    void codeDependsOnState() {
        assertEquals(409, api.post(target(alice.id(), "/activation"), null).status(), "déjà activé");
        JsonObject created = api.post(PATH, creation("bob-h1", Roles.CLINICIEN)).json();
        String bob = created.getJsonObject("compte").getString("id");
        assertEquals(409, api.post(PATH + "/" + bob + "/second-facteur", null).status(), "jamais activé");
        AccountApi.Answer renewed = api.post(PATH + "/" + bob + "/activation", null);
        assertEquals(200, renewed.status());
        assertFalse(created.getString("codeActivation").equals(renewed.json().getString("codeActivation")));
        assertEquals(1, f.store.openActivations(f.tenant, List.of(UUID.fromString(bob))).size(), "un seul code ouvert");

        AccountApi.Answer reset = api.post(target(alice.id(), "/second-facteur"), null);
        assertEquals(200, reset.status(), reset.body());
        assertEquals("a_activer", reset.json().getJsonObject("compte").getString("etat"));
        Account a = f.store.findAccount(f.tenant, alice.id()).orElseThrow();
        assertNull(a.totpSecretEnc());
        assertFalse(a.passwordPhc() == null, "mot de passe gardé");
        assertTrue(f.store.unusedRecoveryCodes(f.tenant, alice.id()).isEmpty(), "codes de secours retirés");
        assertEquals("mfa_reset", f.audit.events.getLast().reason());
        assertEquals(200, api.post(target(alice.id(), "/activation"), null).status(), "code perdu : nouveau code");

        assertEquals(200, api.call("PATCH", target(alice.id(), ""), "{\"actif\":false}").status());
        assertEquals(409, api.post(target(alice.id(), "/activation"), null).status(), "désactivé");
        assertEquals(409, api.post(target(alice.id(), "/second-facteur"), null).status(), "désactivé");
        assertEquals(409, api.post(target(alice.id(), "/mot-de-passe"), null).status(), "désactivé");
    }

    @Test
    @DisplayName("Mot de passe oublié : même compte, mot de passe et second facteur retirés, un code de 24 heures, journalisé ; "
            + "refusé pour un compte jamais activé (son code se renouvelle)")
    void forgottenPassword() {
        String bob = api.post(PATH, creation("bob-h1", Roles.CLINICIEN)).json().getJsonObject("compte").getString("id");
        assertEquals(409, api.post(PATH + "/" + bob + "/mot-de-passe", null).status(), "jamais activé");

        int start = f.audit.events.size();
        AccountApi.Answer reset = api.post(target(alice.id(), "/mot-de-passe"), null);
        assertEquals(200, reset.status(), reset.body());
        assertEquals("no-store", reset.cacheControl());
        assertTrue(reset.json().getString("codeActivation").matches(CODE));
        assertEquals(f.clock.instant().plus(Duration.ofHours(24)).toString(), reset.json().getString("expireLe"));
        JsonObject shown = reset.json().getJsonObject("compte");
        assertEquals(alice.id().toString(), shown.getString("id"), "même compte");
        assertEquals("a_activer", shown.getString("etat"));
        assertEquals(List.of(alice.id() + ".pwd"), since(start).stream().map(AuditEvent::resource).toList());
        assertEquals("password_reset", f.audit.events.getLast().reason());
        assertEquals(admin.id().toString(), f.audit.events.getLast().actor());
        Account a = f.store.findAccount(f.tenant, alice.id()).orElseThrow();
        assertNull(a.passwordPhc());
        assertNull(a.totpSecretEnc());
        assertEquals(List.of(Roles.CLINICIEN), a.roles());
        assertEquals("H1", a.etab());
        assertEquals(f.clock.instant(), a.sessionsFrom());
        assertTrue(f.store.unusedRecoveryCodes(f.tenant, alice.id()).isEmpty(), "codes de secours retirés");

        assertEquals(409, api.post(target(alice.id(), "/second-facteur"), null).status());
        assertEquals(409, api.post(target(alice.id(), "/mot-de-passe"), null).status());
        assertEquals(200, api.post(target(alice.id(), "/activation"), null).status(), "code perdu : nouveau code");
        assertEquals(tn.medimagetrust.iam.account.Activation.Purpose.PASSWORD,
                f.store.openActivations(f.tenant, List.of(alice.id())).getFirst().purpose(), "usage gardé");
    }

    @Test
    @DisplayName("Second facteur déjà réinitialisé, puis mot de passe oublié : les deux se choisissent de nouveau")
    void forgottenPasswordAfterSecondFactor() {
        assertEquals(200, api.post(target(alice.id(), "/second-facteur"), null).status());
        assertEquals(200, api.post(target(alice.id(), "/mot-de-passe"), null).status());
        assertNull(f.store.findAccount(f.tenant, alice.id()).orElseThrow().passwordPhc());
        assertEquals(1, f.store.openActivations(f.tenant, List.of(alice.id())).size());
    }

    @Test
    @DisplayName("Unité facultative à la création : celle de l'administrateur par défaut ; format contrôlé")
    void unit() {
        assertEquals("H1", api.post(PATH, creation("bob-h1", Roles.CLINICIEN)).json().getJsonObject("compte")
                .getString("etab"));
        String withUnit = creation("carol-h1", Roles.CLINICIEN).replace("}", ",\"etab\":\"%s\"}");
        for (String bad : List.of("", " ", "deux mots", "é", "x".repeat(33), "a/b", "a\\\\b", "<b>")) {
            assertEquals(400, api.post(PATH, withUnit.formatted(bad)).status(), bad);
        }
        assertEquals(400, api.post(PATH, creation("carol-h1", Roles.CLINICIEN).replace("}", ",\"etab\":null}")).status());
        assertTrue(f.store.findAccountByLogin(f.tenant, "carol-h1").isEmpty());
        String unit = "Radio-2.B:" + "x".repeat(22);
        AccountApi.Answer created = api.post(PATH, withUnit.formatted(unit));
        assertEquals(201, created.status(), created.body());
        assertEquals(unit, created.json().getJsonObject("compte").getString("etab"));
        assertEquals(unit, f.store.findAccountByLogin(f.tenant, "carol-h1").orElseThrow().etab());
    }

    @Test
    @DisplayName("Curseur absent : première page ; valide : la suite, même si le compte n'existe pas ; piégé : 400, sans lire la liste")
    void cursor() {
        String first = api.get(PATH).body();
        assertTrue(first.contains("admin-h1") && first.contains("alice-h1"));
        String next = api.get(PATH + "?curseur=admin-h1").body();
        assertTrue(next.contains("alice-h1") && !next.contains("admin-h1"));
        assertEquals(next, api.get(PATH + "?curseur=ai-inconnu").body(), "une place, pas un droit");
        assertEquals(0, api.get(PATH + "?curseur=zzz").json().getJsonArray("comptes").size());
        int reads = f.store.listReads;
        assertTrue(reads > 0);
        for (String bad : List.of("", "%20", "ab", "ALICE-H1", "alice-h1%20", "alice-h1%0A", "alice-h1%00", "-alice", "a%25",
                "a__%27%20OR%20%271%27=%271", "alice-h1%27--", "..%2F..%2Fetc", "%C3%A9lodie", "%EF%BC%A1bc", "x".repeat(65),
                "x".repeat(5000))) {
            assertEquals(400, api.get(PATH + "?curseur=" + bad).status(), bad.length() > 70 ? "trop long" : bad);
        }
        assertEquals(reads, f.store.listReads, "liste jamais lue avec un curseur refusé");
    }

    @Test
    @DisplayName("Liste : par identifiant, par pages, sans doublon ni oubli ; page mal formée : 400")
    void pages() {
        for (int i = 0; i < 5; i++) {
            f.createAccount("page-" + i, List.of(Roles.CLINICIEN));
        }
        List<String> seen = new ArrayList<>();
        String next = null;
        do {
            JsonObject page = api.get(PATH + "?taille=3" + (next == null ? "" : "&curseur=" + next)).json();
            page.getJsonArray("comptes").getValuesAs(JsonObject.class).forEach(c -> seen.add(c.getString("identifiant")));
            next = page.getString("suivant", null);
        } while (next != null);
        assertEquals(List.of("admin-h1", "alice-h1", "page-0", "page-1", "page-2", "page-3", "page-4"), seen);
        for (String q : List.of("taille=0", "taille=101", "taille=x", "curseur=A%20B", "curseur=", "taille=", "taille=-1",
                "taille=2147483647", "taille=2147483648", "taille=4294967297", "taille=%2B5", "taille=1e2")) {
            assertEquals(400, api.get(PATH + "?" + q).status(), q);
        }
        assertEquals(200, api.get(PATH + "?taille=100").status());
        // Le service borne lui aussi, avant tout calcul : aucun dépassement, quel que soit l'appelant.
        AccountService accounts = f.components.services().orElseThrow().accounts();
        for (int size : new int[] {Integer.MIN_VALUE, -1, 0, PageRequest.MAX_SIZE + 1, Integer.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class,
                    () -> accounts.list(f.tenant, admin.id(), new PageRequest(PageRequest.START, size)), "" + size);
        }
        assertEquals(7, accounts.list(f.tenant, admin.id(), new PageRequest(PageRequest.START, PageRequest.MAX_SIZE))
                .orElseThrow().accounts().size());
    }
}
