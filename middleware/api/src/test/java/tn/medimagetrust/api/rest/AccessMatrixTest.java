package tn.medimagetrust.api.rest;

import jakarta.annotation.Priority;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.ext.Provider;
import org.jboss.resteasy.core.ResteasyContext;
import org.jboss.resteasy.mock.MockDispatcherFactory;
import org.jboss.resteasy.mock.MockHttpRequest;
import org.jboss.resteasy.mock.MockHttpResponse;
import org.jboss.resteasy.plugins.interceptors.RoleBasedSecurityFeature;
import org.jboss.resteasy.spi.Dispatcher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import tn.medimagetrust.api.data.AlertQualificationRow;
import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.api.data.ReceptionRow;
import tn.medimagetrust.api.checks.CopyCheckService;
import tn.medimagetrust.api.data.ProtocolRow;
import tn.medimagetrust.api.data.RecipientRow;
import tn.medimagetrust.api.emission.EmissionService;
import tn.medimagetrust.api.emission.ReceptionService;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.images.RoniDecision;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.journal.AlertStatus;
import tn.medimagetrust.api.journal.JournalSearch;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.api.keys.KeyRegistryService;
import tn.medimagetrust.api.keys.RevocationReason;
import tn.medimagetrust.api.policy.PolicyService;
import tn.medimagetrust.api.policy.TenantParameter;
import tn.medimagetrust.audit.VerificationReport;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.WebApplicationExceptionMapper;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.RecentAuthenticationFilter;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.dicom.DicomAuditSink;

import java.io.IOException;
import java.io.Reader;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Matrice des droits. L'attendu vient du <b>contrat</b> ({@code x-roles}, {@code x-reauth}), écrit et relu à part de la
 * table Java : une erreur dans l'une des deux fait échouer le test.
 */
@Tag("SEC03")
@DisplayName("Matrice des droits : chaque rôle × chaque opération")
class AccessMatrixTest {

    private static final java.nio.file.Path CONTRACT = java.nio.file.Path.of("..", "..", "frontend", "openapi",
            "medimage.yaml");
    /** Opérations du contrat servies par l'hôte iam (comptes, activation) : contrôlées par AccountContractTest d'iam. */
    private static final Set<String> HOSTED_BY_IAM =
            Set.of("listerComptes", "creerCompte", "modifierCompte", "renouvelerCode", "reinitialiserSecondFacteur",
                    "reinitialiserMotDePasse", "commencerActivation", "terminerActivation");
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    private static final UUID TENANT = UUID.fromString("6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04");
    private static final String SUB = "u-7f3a9c";

    /** Opération lue dans le contrat. */
    private record Operation(String id, String method, String path, Set<String> roles, boolean reauth,
                             boolean isPublic) {
        String uri() {
            return "http://localhost" + path.replace("{kid}", "1002").replace("/alertes/{id}", "/alertes/41").replace("{cle}", "emission_degradee").replaceAll("\\{[^}]+}", "11111111-2222-4333-8444-555555555555");
        }
    }

    private record Answer(int status, String body, String challenge) {
    }

    private final List<AuditEvent> events = new ArrayList<>();
    private final AuditSink sink = events::add;
    private Dispatcher dispatcher;
    private String role;
    private Instant authTime = NOW;

    @BeforeEach
    void start() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        dispatcher = MockDispatcherFactory.createDispatcher();
        var providers = dispatcher.getProviderFactory();
        providers.register(new AccessMatrixFeature());
        providers.register(new RoleBasedSecurityFeature());
        providers.register(new FakeAuthentication());
        providers.register(new AccessMatrixFilter(() -> Optional.of(sink), clock));
        providers.register(new RecentAuthenticationFilter(new CurrentResource(), () -> Optional.of(sink), clock));
        providers.register(new WebApplicationExceptionMapper());
        for (Object resource : List.of(new HealthResource(), new WhoAmIResource(), images(), emissions(), receptions(),
                checks(), new AlertResource(journal()), new JournalResource(journal()), parameters(), keys())) {
            dispatcher.getRegistry().addSingletonResource(resource);
        }
    }

    @Test
    @DisplayName("La matrice est égale au contrat de la PWA (opérations, chemins, rôles, ré-authentification)")
    void matrixEqualsContract() throws IOException {
        Map<String, Object> contract = new TreeMap<>();
        for (Operation o : contract()) {
            contract.put(o.id(), o);
        }
        assertEquals(39, contract.size(), "opérations du contrat");
        assertTrue(contract.keySet().containsAll(HOSTED_BY_IAM));
        contract.keySet().removeAll(HOSTED_BY_IAM);

        Map<String, Object> matrix = new TreeMap<>();
        for (AccessMatrix.Rule r : AccessMatrix.rules()) {
            matrix.put(r.operation(),
                    new Operation(r.operation(), r.method(), r.template(), r.roles(), r.reauth(), r.isPublic()));
        }
        matrix.remove("whoami"); // hors contrat : diagnostic, tous les rôles
        assertEquals(contract, matrix);
    }

    @Tag("SEC10")
    @Test
    @DisplayName("Chaque rôle sur chaque opération : admis → 2xx ; sinon 404 uniforme et ACCESS_DENIED")
    void everyRoleOnEveryOperation() throws IOException {
        String unknown = call("GET", "http://localhost/inexistant", Roles.CLINICIEN).body();
        int played = 0;
        for (Operation o : operations()) {
            for (String r : new TreeSet<>(Roles.ALL)) {
                String label = r + " " + o.id();
                events.clear();
                Answer a = call(o.method(), o.uri(), r);
                if (o.isPublic() || o.roles().contains(r)) {
                    assertTrue(admitted(o, a.status()),
                            label + " : " + a.status());
                    assertTrue(events.isEmpty(), label);
                } else {
                    assertEquals(404, a.status(), label);
                    assertEquals(unknown, a.body(), label + " : corps différent d'une ressource inexistante");
                    assertEquals(1, events.size(), label);
                    AuditEvent e = events.getFirst();
                    assertEquals(AuditEventType.ACCESS_DENIED, e.type(), label);
                    assertEquals(o.id(), e.resource(), label);
                    assertEquals("role_denied", e.reason(), label);
                    assertEquals(TENANT, e.tenant(), label);
                    assertEquals(SUB, e.actor(), label);
                }
                played++;
            }
        }
        assertEquals(32 * 6, played, "31 opérations du contrat sur api et whoami, 6 rôles");
    }

    @Tag("SEC10")
    @Test
    @DisplayName("SEC10 : chaque opération refusée à un administrateur est signalée ; aucun autre rôle ; signalement en panne : toujours 404")
    void administratorAttemptsAreReported() throws IOException {
        List<String> attempts = new ArrayList<>();
        for (boolean broken : new boolean[] {false, true}) {
            dispatcher = MockDispatcherFactory.createDispatcher();
            dispatcher.getProviderFactory().register(new FakeAuthentication());
            dispatcher.getProviderFactory().register(new AccessMatrixFilter(() -> Optional.of(sink), (who, operation) -> {
                attempts.add(who.sub() + " " + operation);
                if (broken) {
                    throw new IllegalStateException("base arrêtée");
                }
            }, Clock.systemUTC()));
            for (Object resource : List.of(images(), new AlertResource(journal()), new JournalResource(journal()), keys())) {
                dispatcher.getRegistry().addSingletonResource(resource);
            }
            Set<String> wanted = Set.of("listerImages", "importerImage", "apercuImage", "listerCles", "creerCle", "revoquerCle",
                    "lireJournal", "verifierChaine", "qualifierAlerte");
            int played = 0;
            for (Operation o : operations()) {
                if (wanted.contains(o.id())) {
                    attempts.clear();
                    assertEquals(404, call(o.method(), o.uri(), Roles.ADMINISTRATEUR).status(), o.id());
                    assertEquals(List.of(SUB + " " + o.id()), attempts);
                    attempts.clear();
                    assertEquals(404, call(o.method(), o.uri(), Roles.SERVICE).status(), o.id());
                    assertEquals(List.of(), attempts, o.id());
                    played++;
                }
            }
            assertEquals(wanted.size(), played);
        }
    }

    @Test
    @DisplayName("Sans jeton : 401 partout, sauf opération publique ; rien n'est écrit dans le journal")
    void withoutToken() throws IOException {
        for (Operation o : operations()) {
            Answer a = call(o.method(), o.uri(), null);
            assertEquals(o.isPublic() ? 200 : 401, a.status(), o.id());
            assertEquals(o.isPublic() ? null : "Bearer", a.challenge(), o.id());
        }
        assertTrue(events.isEmpty());
    }

    @Test
    @DisplayName("Authentification de plus de 5 min : 401 sur les opérations critiques, mais 404 au rôle interdit")
    void oldAuthentication() throws IOException {
        authTime = NOW.minusSeconds(301);
        int critical = 0;
        for (Operation o : operations()) {
            if (o.isPublic()) {
                continue;
            }
            for (String r : new TreeSet<>(Roles.ALL)) {
                int status = call(o.method(), o.uri(), r).status();
                if (!o.roles().contains(r)) {
                    assertEquals(404, status, r + " " + o.id());
                } else if (o.reauth()) {
                    assertEquals(401, status, r + " " + o.id());
                    critical++;
                } else {
                    assertTrue(admitted(o, status),
                            r + " " + o.id());
                }
            }
        }
        assertEquals(8, critical);
    }

    @Test
    @DisplayName("Compte sans rôle, ou rôle inconnu : 404")
    void noKnownRole() {
        for (String r : List.of("", "visiteur", "CLINICIEN")) {
            assertEquals(404, call("GET", "http://localhost/images", r).status(), r);
        }
    }

    @Test
    @DisplayName("Journal indisponible : le refus reste un 404")
    void auditFailureStillRefuses() {
        dispatcher = MockDispatcherFactory.createDispatcher();
        dispatcher.getProviderFactory().register(new FakeAuthentication());
        dispatcher.getProviderFactory().register(new AccessMatrixFilter(Optional::empty, Clock.systemUTC()));
        dispatcher.getRegistry().addSingletonResource(images());
        assertEquals(404, call("GET", "http://localhost/images", Roles.SERVICE).status());
    }

    @Test
    @DisplayName("Opération absente de la matrice : 404 pour tous les rôles si elle était servie")
    void undeclaredOperationIsRefused() {
        dispatcher = MockDispatcherFactory.createDispatcher();
        dispatcher.getProviderFactory().register(new FakeAuthentication());
        dispatcher.getProviderFactory().register(new AccessMatrixFilter(() -> Optional.of(sink), Clock.systemUTC()));
        dispatcher.getRegistry().addSingletonResource(new Undeclared());
        for (String r : Roles.ALL) {
            events.clear();
            assertEquals(404, call("DELETE", "http://localhost/images", r).status(), r);
            assertEquals("not_in_matrix", events.getFirst().reason());
        }
        assertEquals(401, call("DELETE", "http://localhost/images", null).status());
    }

    @Test
    @DisplayName("Démarrage refusé : opération absente, rôles différents, ré-authentification absente ou différente")
    void startupValidation() {
        for (Class<?> type : List.of(HealthResource.class, WhoAmIResource.class, ImageResource.class,
                EmissionResource.class, ReceptionResource.class, CopyCheckResource.class, AlertResource.class,
                JournalResource.class, ParameterResource.class, KeyResource.class)) {
            for (Method m : type.getDeclaredMethods()) {
                if (java.lang.reflect.Modifier.isPublic(m.getModifiers()) && !m.isSynthetic()) {
                    AccessMatrix.validate(type, m);
                }
            }
        }
        for (Class<?> type : List.of(Undeclared.class, OtherRoles.class, PublicByMistake.class, NoReauth.class,
                LongReauth.class, NoAnnotation.class)) {
            assertThrows(IllegalStateException.class,
                    () -> AccessMatrix.validate(type, type.getDeclaredMethods()[0]), type.getSimpleName());
        }
    }

    // ---------------------------------------------------------------------------------------------------- aides

    /** La vraie ressource, sur un service qui répond toujours : seuls les droits sont en jeu ici. */
    private ImageResource images() {
        ImageRow row = new ImageRow();
        row.id = UUID.randomUUID();
        row.caseRef = UUID.randomUUID();
        row.state = "marquable";
        row.modality = "CT";
        row.importedAt = NOW;
        row.sha256 = new byte[32];
        ImageService service = new ImageService() {
            @Override
            public void requireConfigured(MedImagePrincipal who) {
            }

            @Override
            public boolean otherPersonRequired(MedImagePrincipal who, ImageRow image) {
                return false;
            }

            @Override
            public Page<ImageRow> list(MedImagePrincipal who, Page.Position from, int size) {
                return new Page<>(List.of(row), Optional.empty());
            }

            @Override
            public Optional<ImageRow> find(MedImagePrincipal who, UUID id) {
                return Optional.of(row);
            }

            @Override
            public ImageRow importImage(MedImagePrincipal who, byte[] file, byte[] sha256, DicomAuditSink dicom) {
                return row;
            }

            @Override
            public Optional<byte[]> preview(MedImagePrincipal who, UUID id) {
                return Optional.of(new byte[1]);
            }

            @Override
            public Optional<byte[]> mask(MedImagePrincipal who, UUID id) {
                return Optional.of(new byte[1]);
            }

            @Override
            public Optional<ImageRow> decide(MedImagePrincipal who, UUID id, RoniDecision decision) {
                return Optional.of(row);
            }
        };
        return new ImageResource(service, new ProcessingQueue(Runnable::run), sink, Clock.systemUTC());
    }

    private static EmissionResource emissions() {
        EmissionService.Status status = new EmissionService.Status(UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), "clinique", "en_cours", null, NOW);
        return new EmissionResource(new EmissionService() {
            @Override
            public List<RecipientRow> recipients(MedImagePrincipal who, String flow) {
                return List.of();
            }

            @Override
            public List<ProtocolRow> protocols(MedImagePrincipal who) {
                return List.of();
            }

            @Override
            public Optional<Status> submit(MedImagePrincipal who, Demand demand) {
                return Optional.of(status);
            }

            @Override
            public Optional<Status> find(MedImagePrincipal who, UUID id) {
                return Optional.of(status);
            }
        });
    }

    private static ReceptionResource receptions() {
        ReceptionRow row = new ReceptionRow();
        row.emissionId = UUID.randomUUID();
        row.flow = "clinique";
        row.senderLabel = "Site";
        row.receivedAt = NOW;
        row.modality = "CT";
        return new ReceptionResource(new ReceptionService() {
            @Override
            public Page<ReceptionRow> list(MedImagePrincipal who, Page.Position from, int size) {
                return new Page<>(List.of(row), Optional.empty());
            }

            @Override
            public Optional<ReceptionRow> find(MedImagePrincipal who, UUID emission) {
                return Optional.of(row);
            }

            @Override
            public Optional<byte[]> preview(MedImagePrincipal who, UUID emission) {
                return Optional.of(new byte[1]);
            }

            @Override
            public Optional<byte[]> download(MedImagePrincipal who, UUID emission) {
                return Optional.of(new byte[1]);
            }
        }, new DownloadSlot(new ProcessingQueue(Runnable::run)));
    }

    private CopyCheckResource checks() {
        CopyCheckService.Verification verdict = new CopyCheckService.Verification(UUID.randomUUID(), false, null,
                new byte[32]);
        CopyCheckService.Analysis report = new CopyCheckService.Analysis(UUID.randomUUID(), "impossible", null, List.of(),
                new byte[32]);
        return new CopyCheckResource(new CopyCheckService() {
            @Override
            public Verification verify(MedImagePrincipal who, byte[] file, byte[] sha256, DicomAuditSink sink) {
                return verdict;
            }

            @Override
            public Optional<Verification> verification(MedImagePrincipal who, UUID id) {
                return Optional.of(verdict);
            }

            @Override
            public boolean mayExtract(MedImagePrincipal who) {
                return true;
            }

            @Override
            public Optional<UUID> extract(MedImagePrincipal who, byte[] file, DicomAuditSink sink) {
                return Optional.of(UUID.randomUUID());
            }

            @Override
            public Optional<Origin> origin(MedImagePrincipal who, UUID imageId) {
                return Optional.of(new Origin(imageId, null, List.of()));
            }

            @Override
            public Analysis analyze(MedImagePrincipal who, Origin origin, byte[] file, byte[] sha256, DicomAuditSink sink) {
                return report;
            }

            @Override
            public Optional<Analysis> analysis(MedImagePrincipal who, UUID id) {
                return Optional.of(report);
            }
        }, new ProcessingQueue(Runnable::run), sink, Clock.systemUTC());
    }

    private static JournalService journal() {
        return new JournalService() {
            @Override
            public Entries entries(UUID tenant, JournalSearch search) {
                return new Entries(List.of(), OptionalLong.empty());
            }

            @Override
            public Alerts qualifiedAlerts(UUID tenant, JournalSearch search, AlertStatus status) {
                return new Alerts(List.of(), OptionalLong.empty());
            }

            @Override
            public Optional<AlertQualificationRow> qualify(UUID tenant, long alert, AlertStatus status, String comment,
                                                           String author) {
                AlertQualificationRow row = new AlertQualificationRow();
                row.status = status.code();
                row.author = author;
                row.qualifiedAt = NOW;
                return Optional.of(row);
            }

            @Override
            public VerificationReport verifyOnDemand(UUID tenant, String actor) {
                return new VerificationReport(true, 1, 0, List.of());
            }
        };
    }

    private static ParameterResource parameters() {
        return new ParameterResource(new PolicyService() {
            @Override
            public Map<TenantParameter, Boolean> values(MedImagePrincipal who) {
                return Map.of();
            }

            @Override
            public boolean set(MedImagePrincipal who, TenantParameter parameter, boolean value) {
                return value;
            }

            @Override
            public Map<tn.medimagetrust.common.limit.ImportQuota, Integer> quotas(MedImagePrincipal who) {
                return Map.of();
            }
        });
    }

    private static KeyResource keys() {
        return new KeyResource(new KeyRegistryService() {
            @Override
            public Registry list(MedImagePrincipal who) {
                return new Registry("Site", List.of());
            }

            @Override
            public boolean known(MedImagePrincipal who, int kid) {
                return true;
            }

            @Override
            public int create(MedImagePrincipal who, Optional<Integer> replaces) {
                return 1003;
            }

            @Override
            public boolean revoke(MedImagePrincipal who, int kid, RevocationReason reason) {
                return true;
            }
        });
    }

    /** Opérations servies par api : celles du contrat, plus whoami. */
    private static List<Operation> operations() throws IOException {
        List<Operation> out = new ArrayList<>(contract());
        out.removeIf(o -> HOSTED_BY_IAM.contains(o.id()));
        out.add(new Operation("whoami", "GET", "/whoami", Roles.ALL, false, false));
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Operation> contract() throws IOException {
        List<Operation> out = new ArrayList<>();
        try (Reader in = Files.newBufferedReader(CONTRACT, StandardCharsets.UTF_8)) {
            Map<String, Object> root = new Yaml(new SafeConstructor(new LoaderOptions())).load(in);
            for (var path : ((Map<String, Map<String, Object>>) root.get("paths")).entrySet()) {
                for (String method : List.of("get", "post", "put", "patch", "delete")) {
                    Map<String, Object> op = (Map<String, Object>) path.getValue().get(method);
                    if (op == null) {
                        continue;
                    }
                    List<String> roles = (List<String>) op.getOrDefault("x-roles", List.of());
                    boolean open = op.get("security") instanceof List<?> l && l.isEmpty();
                    assertFalse(!open && roles.isEmpty(), "opération sans rôle : " + op.get("operationId"));
                    out.add(new Operation((String) op.get("operationId"), method.toUpperCase(java.util.Locale.ROOT),
                            path.getKey(), Set.copyOf(roles), Boolean.TRUE.equals(op.get("x-reauth")), open));
                }
            }
        }
        return out;
    }

    /** Réponse d'une opération admise : 201 pour un import, une nouvelle clé ou une qualification, 202 pour un traitement, sinon 200. */
    private static boolean admitted(Operation o, int status) {
        return status == switch (o.id()) {
            case "importerImage", "creerCle", "renouvelerCle", "qualifierAlerte" -> 201;
            case "emettreClinique", "exporterRecherche", "verifier", "analyser" -> 202;
            default -> 200;
        };
    }

    private Answer call(String method, String uri, String as) {
        try {
            role = as;
            MockHttpResponse response = new MockHttpResponse();
            MockHttpRequest request = MockHttpRequest.create(method,
                    uri.endsWith("/destinataires") ? uri + "?flux=clinique"
                            : uri.endsWith("/analyses") ? uri + "?imageId=" + UUID.randomUUID() : uri);
            if (method.equals("POST") && uri.matches(".*/(images|verifications|extractions-lien|analyses)")) {
                byte[] file = {1};
                request.content(file).header("Content-Type", "application/dicom").header("Content-Length", "1")
                        .header("Repr-Digest", ImageCalls.digest(file));
            } else if (uri.endsWith("/decision-roni")) {
                request.content("{\"decision\":\"refuser\",\"motif\":\"autre\"}".getBytes(StandardCharsets.UTF_8))
                        .header("Content-Type", "application/json");
            } else if (uri.endsWith("/qualification")) {
                request.content("{\"statut\":\"examinee\"}".getBytes(StandardCharsets.UTF_8))
                        .header("Content-Type", "application/json");
            } else if (uri.endsWith("/revocation")) {
                request.content("{\"motif\":\"autre\"}".getBytes(StandardCharsets.UTF_8))
                        .header("Content-Type", "application/json");
            } else if (method.equals("PUT") && uri.contains("/admin/parametres/")) {
                request.content("{\"valeur\":\"oui\"}".getBytes(StandardCharsets.UTF_8))
                        .header("Content-Type", "application/json");
            } else if (uri.endsWith("/exports-recherche")) {
                String id = UUID.randomUUID().toString();
                request.content(("{\"imageId\":\"" + id + "\",\"laboratoireId\":\"" + id + "\",\"protocoleId\":\"" + id
                        + "\",\"attestationAucunIdentifiantIncruste\":true}").getBytes(StandardCharsets.UTF_8))
                        .header("Content-Type", "application/json");
            } else if (uri.endsWith("/emissions")) {
                String id = UUID.randomUUID().toString();
                request.content(("{\"imageId\":\"" + id + "\",\"destinataireId\":\"" + id
                        + "\",\"modeDegradeAccepte\":false}").getBytes(StandardCharsets.UTF_8))
                        .header("Content-Type", "application/json");
            }
            dispatcher.invoke(request, response);
            Object challenge = response.getOutputHeaders().getFirst("WWW-Authenticate");
            return new Answer(response.getStatus(), response.getContentAsString(),
                    challenge == null ? null : challenge.toString());
        } catch (Exception e) {
            throw new AssertionError(method + " " + uri, e);
        }
    }

    /** Remplace le filtre de jeton : installe le principal du rôle joué ({@code null} : requête sans jeton). */
    @Provider
    @Priority(Priorities.AUTHENTICATION)
    private final class FakeAuthentication implements ContainerRequestFilter {
        @Override
        public void filter(ContainerRequestContext request) {
            request.setSecurityContext(role == null ? TokenSecurityContext.anonymous(true)
                    : new TokenSecurityContext(new MedImagePrincipal(SUB, TENANT,
                            role.isEmpty() ? Set.of() : Set.of(role), null, authTime, List.of("pwd", "otp"), "jti-1"),
                            true));
        }
    }

    /** Méthode de ressource de la requête en cours. */
    private static final class CurrentResource implements ResourceInfo {
        @Override
        public Method getResourceMethod() {
            return ResteasyContext.getContextData(ResourceInfo.class).getResourceMethod();
        }

        @Override
        public Class<?> getResourceClass() {
            return ResteasyContext.getContextData(ResourceInfo.class).getResourceClass();
        }
    }

    @Path("/images")
    public static class Undeclared {
        @DELETE
        @RolesAllowed(Roles.CLINICIEN)
        public void delete() {
        }
    }

    @Path("/images")
    public static class OtherRoles {
        @GET
        @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE, Roles.CHERCHEUR})
        public void list() {
        }
    }

    @Path("/images")
    public static class PublicByMistake {
        @GET
        @PermitAll
        public void list() {
        }
    }

    @Path("/cles")
    public static class NoReauth {
        @jakarta.ws.rs.POST
        @RolesAllowed(Roles.RESPONSABLE_SECURITE)
        public void add() {
        }
    }

    @Path("/cles")
    public static class LongReauth {
        @jakarta.ws.rs.POST
        @RolesAllowed(Roles.RESPONSABLE_SECURITE)
        @RequireRecentAuth(maxAgeSeconds = 3600)
        public void add() {
        }
    }

    @Path("/images")
    public static class NoAnnotation {
        @GET
        public void list() {
        }
    }
}
