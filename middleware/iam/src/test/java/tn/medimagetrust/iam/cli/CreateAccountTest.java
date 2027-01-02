package tn.medimagetrust.iam.cli;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.InMemoryIamStore;
import tn.medimagetrust.iam.testsupport.TestSigningKeyProvider;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Outil de création de compte ({@code scripts/iam/create-account.sh}) : choix du tenant. {@code --tenant} inconnu ou
 * suspendu : compte non créé ; {@code --create-tenant} : tenant actif créé, compte dedans ; aucun compte dans le
 * tenant plateforme ; nom de tenant déjà pris : rien n'est créé. Les mots de passe saisis au clavier ne sont pas en
 * jeu : {@link CreateAccount#create} reçoit le PHC déjà calculé. Sans terminal interactif, l'outil refuse de démarrer
 * ; le mot de passe de la base vient d'un fichier lisible par son seul propriétaire, ou du clavier.
 */
@DisplayName("CreateAccount : tenant existant et actif, ou créé ; jamais la plateforme")
class CreateAccountTest {

    private static final String LOGIN = "admin-h1";

    private final SecureRandom random = new SecureRandom();
    private InMemoryIamStore store;
    private TestSupport.RecordingAuditSink audit;
    private PasswordHasher hasher;
    private TotpSecretCipher cipher;
    private String phc;
    private StringWriter output;
    private PrintWriter out;

    @BeforeEach
    void setUp() {
        store = new InMemoryIamStore();
        audit = new TestSupport.RecordingAuditSink();
        hasher = new PasswordHasher(new PasswordHasher.Params(1024, 1, 1), random);
        TestSigningKeyProvider keys = new TestSigningKeyProvider(Instant.parse("2026-11-01T00:00:00Z"));
        cipher = new TotpSecretCipher(keys::totpKey, random);
        phc = hasher.hash(PasswordPolicy.hashInput(CharBuffer.wrap(UUID.randomUUID().toString())));
        output = new StringWriter();
        out = new PrintWriter(output, true);
    }

    private static String[] args(String... tenantOptions) {
        List<String> a = new java.util.ArrayList<>(List.of("--jdbc-url", "jdbc:postgresql://localhost/medimage",
                "--db-user", "medimage_admin", "--login", LOGIN, "--etab", "H1", "--roles", Roles.ADMINISTRATEUR));
        a.addAll(List.of(tenantOptions));
        return a.toArray(String[]::new);
    }

    private CreateAccount.Options options(String... tenantOptions) {
        return CreateAccount.options(args(tenantOptions)).orElseThrow();
    }

    private Optional<CreateAccount.Created> create(IamStore s, CreateAccount.Options o) {
        return CreateAccount.create(s, audit, o, phc, cipher, hasher, random, out);
    }

    @Test
    @DisplayName("Administrateur avec un autre rôle : refusé avec la raison (SEC10)")
    void administratorHasNoOtherRole() {
        String[] a = args("--tenant", UUID.randomUUID().toString());
        a[java.util.Arrays.asList(a).indexOf(Roles.ADMINISTRATEUR)] = Roles.ADMINISTRATEUR + "," + Roles.CLINICIEN;
        assertTrue(CreateAccount.options(a).isEmpty());
        assertTrue(CreateAccount.problems(a).stream().anyMatch(p -> p.contains("un administrateur n'a aucun autre rôle")));
    }

    @Test
    @DisplayName("--tenant inconnu : compte non créé, message précis")
    void unknownTenantRefused() {
        UUID unknown = UUID.randomUUID();
        assertTrue(create(store, options("--tenant", unknown.toString())).isEmpty());
        assertTrue(store.findAccountByLogin(unknown, LOGIN).isEmpty());
        assertTrue(store.findTenant(unknown).isEmpty(), "aucun tenant créé au passage");
        assertTrue(output.toString().contains("Tenant inconnu : " + unknown + ". Compte non créé."), output.toString());
    }

    @Test
    @DisplayName("--tenant suspendu : compte non créé ; le même tenant, actif, accepte le compte")
    void suspendedTenantRefused() {
        UUID suspended = IamFixture.newTenant(store, "hopital-suspendu");
        store.suspendTenant(suspended);
        assertTrue(create(store, options("--tenant", suspended.toString())).isEmpty());
        assertTrue(store.findAccountByLogin(suspended, LOGIN).isEmpty());
        assertTrue(output.toString().contains("Tenant suspendu : " + suspended + " (hopital-suspendu). Compte non créé."),
                output.toString());

        UUID active = IamFixture.newTenant(store, "hopital-actif");
        CreateAccount.Created c = create(store, options("--tenant", active.toString())).orElseThrow();
        assertEquals(active, c.tenant());
        assertEquals(c.id(), store.findAccountByLogin(active, LOGIN).orElseThrow().id());
    }

    @Test
    @DisplayName("--create-tenant : tenant actif créé (identifiant aléatoire, jamais la plateforme), compte dedans, "
            + "TOTP non confirmé, 10 codes de secours")
    void createTenant() {
        CreateAccount.Created c = create(store, options("--create-tenant", "hopital-h2")).orElseThrow();
        assertNotEquals(TenantIds.PLATFORM, c.tenant());
        assertTrue(TenantIds.isTenant(c.tenant().toString()));
        assertEquals(Optional.of(new IamStore.TenantInfo(c.tenant(), "hopital-h2", true)), store.findTenant(c.tenant()));
        Account a = store.findAccount(c.tenant(), c.id()).orElseThrow();
        assertEquals(c.tenant(), a.tenant());
        assertFalse(a.totpConfirmed());
        assertEquals(List.of(Roles.ADMINISTRATEUR), a.roles());
        assertEquals(10, store.unusedRecoveryCodes(c.tenant(), c.id()).size());
        assertTrue(output.toString().contains("Tenant créé : hopital-h2, identifiant " + c.tenant()));
        // Deux créations : deux tenants distincts, et le même identifiant de connexion dans chacun.
        CreateAccount.Created other = create(store, options("--create-tenant", "hopital-h3")).orElseThrow();
        assertNotEquals(c.tenant(), other.tenant());
        assertEquals(other.id(), store.findAccountByLogin(other.tenant(), LOGIN).orElseThrow().id());
    }

    @Test
    @DisplayName("Tenant plateforme : refusé par les options, par le choix du tenant et par le compte lui-même")
    void platformTenantRefused() {
        String platform = TenantIds.PLATFORM.toString();
        assertTrue(CreateAccount.options(args("--tenant", platform)).isEmpty(), "options : usage");
        CreateAccount.Options forced = new CreateAccount.Options("u", "d", LOGIN, "H1", Optional.of(TenantIds.PLATFORM),
                null, List.of(Roles.ADMINISTRATEUR));
        assertTrue(create(store, forced).isEmpty(), "même en contournant la lecture des options");
        assertThrows(IllegalArgumentException.class, () -> new Account(TenantIds.PLATFORM, UUID.randomUUID(), LOGIN,
                phc, null, false, null, 0, List.of(Roles.ADMINISTRATEUR), "H1", ThrottlePolicy.State.CLEAR),
                "aucun compte dans la plateforme");
    }

    @Test
    @DisplayName("Options : exactement un choix de tenant, UUID canonique, nom de tenant valide")
    void tenantOptions() {
        UUID t = UUID.randomUUID();
        assertTrue(CreateAccount.options(args()).isEmpty(), "aucun tenant");
        assertTrue(CreateAccount.options(args("--tenant", t.toString(), "--create-tenant", "h2")).isEmpty(), "les deux");
        assertTrue(CreateAccount.options(args("--tenant", t.toString().toUpperCase(Locale.ROOT))).isEmpty());
        assertTrue(CreateAccount.options(args("--tenant", "default")).isEmpty(), "« default » d'avant le multi-tenant");
        assertTrue(CreateAccount.options(args("--create-tenant", " espace-en-tete")).isEmpty());
        assertTrue(CreateAccount.options(args("--create-tenant", "x".repeat(65))).isEmpty());
        assertEquals(Optional.of(t), options("--tenant", t.toString()).tenant());
        assertEquals("hopital-h1", options("--create-tenant", "hopital-h1").newTenantName());
        assertThrows(IllegalArgumentException.class, () -> CreateAccount.options(args("--tenant-header", "x")));
    }

    @Test
    @DisplayName("--create-tenant d'un nom déjà pris : refus propre, aucun tenant ni compte créé")
    void existingTenantNameRefused() {
        CreateAccount.Created first = create(store, options("--create-tenant", "hopital-h4")).orElseThrow();
        output.getBuffer().setLength(0);
        assertTrue(create(store, options("--create-tenant", "hopital-h4")).isEmpty());
        assertEquals("Tenant déjà existant : hopital-h4. Rien n'est créé.", output.toString().strip());
        assertEquals(Optional.of(new IamStore.TenantInfo(first.tenant(), "hopital-h4", true)),
                store.findTenantByName("hopital-h4"));
        assertEquals(first.id(), store.findAccountByLogin(first.tenant(), LOGIN).orElseThrow().id(),
                "le compte du premier tenant reste le seul");
    }

    @Test
    @DisplayName("Sans terminal interactif (console absente ou entrée redirigée) : refus avant toute lecture")
    void terminalRequired() {
        assertThrows(IllegalStateException.class, () -> CreateAccount.requireTerminal(null));
        // Sous Maven, l'entrée et la sortie du test sont redirigées : console absente, ou présente sans terminal.
        assertThrows(IllegalStateException.class, () -> CreateAccount.requireTerminal(System.console()));
    }

    @Test
    @DisplayName("--db-password-file : chemin lu par les options, jamais vide ; sans l'option, saisie au clavier")
    void dbPasswordFileOption() {
        assertEquals(Optional.empty(), options("--create-tenant", "h5").dbPasswordFile());
        assertEquals(Optional.of(Path.of("/etc/medimage/db-admin.pass")),
                options("--create-tenant", "h5", "--db-password-file", "/etc/medimage/db-admin.pass").dbPasswordFile());
        assertTrue(CreateAccount.options(args("--create-tenant", "h5", "--db-password-file", " ")).isEmpty());
        assertTrue(CreateAccount.options(args("--create-tenant", "h5", "--db-password-file")).isEmpty(),
                "option sans valeur : usage");
    }

    @Test
    @DisplayName("Fichier du mot de passe de la base : première ligne ; vide, absent ou ouvert au groupe : refus "
            + "sans le mot de passe dans le message")
    void dbPasswordFile(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("db.pass");
        String secret = "s3cret-" + UUID.randomUUID();
        Files.writeString(file, secret + "\nligne ignorée\n", StandardCharsets.UTF_8);
        boolean posix = Files.getFileAttributeView(file, PosixFileAttributeView.class) != null;
        if (posix) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
        assertArrayEquals(secret.toCharArray(), CreateAccount.readDbPasswordFile(file));

        if (posix) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r-----"));
            IllegalStateException open = assertThrows(IllegalStateException.class,
                    () -> CreateAccount.readDbPasswordFile(file));
            assertFalse(open.getMessage().contains(secret));
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw----r--"));
            assertThrows(IllegalStateException.class, () -> CreateAccount.readDbPasswordFile(file));
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
        Files.writeString(file, "  \n", StandardCharsets.UTF_8);
        assertThrows(IllegalStateException.class, () -> CreateAccount.readDbPasswordFile(file));
        assertThrows(IllegalStateException.class, () -> CreateAccount.readDbPasswordFile(dir.resolve("absent")));
    }

    @Test
    @DisplayName("Création écrite au journal avant le compte, administrateur compris ; journal en panne : aucun compte")
    void auditedBeforeCreation() {
        UUID t = IamFixture.newTenant(store, "hopital-journal");
        CreateAccount.Created c = create(store, options("--tenant", t.toString())).orElseThrow();
        assertEquals(List.of("account_created " + c.id() + ".new", "role_added " + c.id() + ".aad"),
                audit.events.stream().map(e -> e.reason() + " " + e.resource()).toList());
        assertTrue(audit.events.stream().allMatch(e -> e.tenant().equals(t) && e.actor().startsWith("cli")));

        audit.fail = true;
        UUID other = IamFixture.newTenant(store, "hopital-journal-2");
        assertTrue(create(store, options("--tenant", other.toString())).isEmpty());
        assertTrue(store.findAccountByLogin(other, LOGIN).isEmpty());
        assertTrue(output.toString().contains("Audit impossible"));
    }

    @Test
    @Tag("postgres")
    @DisplayName("PostgreSQL 18, rôle iam_admin : --create-tenant écrit le registre ; la plateforme, présente et "
            + "active dans le registre, est refusée ; tenant suspendu refusé ; nom déjà pris refusé")
    void onPostgres() throws Exception {
        try (PostgresSupport db = PostgresSupport.open();
             EntityManagerFactory emf = IamPersistence.open(db.jdbcUrl(), db.user("admin"), db.password(), Map.of())) {
            RepositoryIamStore admin = new RepositoryIamStore(() -> emf);
            assertTrue(admin.findTenant(TenantIds.PLATFORM).orElseThrow().active(), "plateforme dans le registre");
            CreateAccount.Options forced = new CreateAccount.Options("u", "d", LOGIN, "H1",
                    Optional.of(TenantIds.PLATFORM), null, List.of(Roles.ADMINISTRATEUR));
            assertTrue(create(admin, forced).isEmpty());

            CreateAccount.Created c = create(admin, options("--create-tenant", "hopital-pg")).orElseThrow();
            assertEquals(Optional.of(new IamStore.TenantInfo(c.tenant(), "hopital-pg", true)),
                    admin.findTenant(c.tenant()));
            assertEquals(c.id(), admin.findAccountByLogin(c.tenant(), LOGIN).orElseThrow().id());
            assertEquals(10, admin.unusedRecoveryCodes(c.tenant(), c.id()).size());

            UUID suspended = UUID.randomUUID();
            admin.createTenant(suspended, "hopital-suspendu");
            try (java.sql.Connection sql = db.admin(); java.sql.PreparedStatement ps = sql.prepareStatement(
                    "UPDATE tenant SET status = 'suspended' WHERE id = ?")) {
                ps.setObject(1, suspended);
                assertEquals(1, ps.executeUpdate());
            }
            assertTrue(create(admin, options("--tenant", suspended.toString())).isEmpty());
            assertTrue(create(admin, options("--tenant", UUID.randomUUID().toString())).isEmpty());

            // Nom déjà pris : refus propre (lecture du registre par iam_admin), aucun tenant ajouté.
            assertEquals(Optional.of(new IamStore.TenantInfo(c.tenant(), "hopital-pg", true)),
                    admin.findTenantByName("hopital-pg"));
            assertTrue(create(admin, options("--create-tenant", "hopital-pg")).isEmpty());
            try (java.sql.Connection sql = db.admin(); java.sql.Statement st = sql.createStatement();
                 java.sql.ResultSet rs = st.executeQuery("SELECT count(*) FROM tenant WHERE name = 'hopital-pg'")) {
                assertTrue(rs.next());
                assertEquals(1, rs.getLong(1));
            }
        }
    }

    @Test
    @DisplayName("Saisies refusées avec la raison et la règle exacte : identifiant, établissement, rôle, tenant ; "
            + "jamais « base indisponible »")
    void preciseInputProblems() {
        Map<String, String[]> cases = new java.util.LinkedHashMap<>();
        cases.put("Identifiant refusé : il doit respecter ^[a-z0-9][a-z0-9._-]{2,63}$",
                replace(args("--tenant", UUID.randomUUID().toString()), "--login", "Admin-H1"));
        cases.put("Établissement refusé : il doit respecter ^[A-Za-z0-9._:-]{1,32}$",
                replace(args("--tenant", UUID.randomUUID().toString()), "--etab", "Hôpital H1"));
        cases.put("Rôle inconnu : « admin »",
                replace(args("--tenant", UUID.randomUUID().toString()), "--roles", "admin"));
        cases.put("Tenant refusé : --tenant attend un UUID canonique en minuscules",
                args("--tenant", UUID.randomUUID().toString().toUpperCase(java.util.Locale.ROOT)));
        cases.put("Choisir exactement une option : --tenant <uuid> ou --create-tenant <nom>.", args());
        cases.put("Option inconnue : --mot-de-passe", args("--tenant", UUID.randomUUID().toString(), "--mot-de-passe",
                "x"));
        cases.forEach((message, a) -> {
            java.util.List<String> problems = CreateAccount.problems(a);
            assertTrue(problems.stream().anyMatch(p -> p.startsWith(message)), message + " : " + problems);
            if (message.startsWith("Option inconnue")) {
                org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                        () -> CreateAccount.options(a), message);
            } else {
                assertTrue(CreateAccount.options(a).isEmpty(), message);
            }
            assertTrue(problems.stream().noneMatch(p -> p.toLowerCase(java.util.Locale.ROOT).contains("indisponible")));
        });
        assertEquals(List.of(), CreateAccount.problems(args("--tenant", UUID.randomUUID().toString())));
        assertTrue(CreateAccount.HELP.contains("^[a-z0-9][a-z0-9._-]{2,63}$")
                && CreateAccount.HELP.contains("^[A-Za-z0-9._:-]{1,32}$"), "--help décrit les formats");
    }

    @Test
    @DisplayName("Identifiant déjà pris dans le tenant : refus précis, aucun second compte")
    void duplicateLoginRefused() {
        UUID tenant = IamFixture.newTenant(store, "hopital-doublon");
        create(store, options("--tenant", tenant.toString())).orElseThrow();
        assertTrue(create(store, options("--tenant", tenant.toString())).isEmpty());
        assertTrue(output.toString().contains("Identifiant déjà pris dans ce tenant : " + LOGIN + "."));
    }

    private static String[] replace(String[] a, String option, String value) {
        String[] copy = a.clone();
        for (int i = 0; i + 1 < copy.length; i += 2) {
            if (copy[i].equals(option)) {
                copy[i + 1] = value;
            }
        }
        return copy;
    }
}
