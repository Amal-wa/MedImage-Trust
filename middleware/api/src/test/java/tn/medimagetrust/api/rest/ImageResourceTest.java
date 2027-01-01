package tn.medimagetrust.api.rest;

import org.jboss.resteasy.mock.MockHttpResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.images.RoniDecision;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Images, entrées HTTP : taille, type, empreinte, décision et identifiants contrôlés avant tout traitement")
class ImageResourceTest {

    private static final MedImagePrincipal WHO = new MedImagePrincipal(UUID.randomUUID().toString(), UUID.randomUUID(),
            Set.of(Roles.CLINICIEN), null, null, List.of(), "jti-1");
    private static final byte[] FILE = new byte[300];

    private final List<String> reached = new ArrayList<>();
    private boolean keyMissing;

    /** Aucune entrée invalide ne doit atteindre le service, sauf l'inscription au journal d'un fichier refusé. */
    private final ImageService service = new ImageService() {
        @Override
        public void requireConfigured(MedImagePrincipal who) {
            if (keyMissing) {
                throw new tn.medimagetrust.api.keys.ServiceNotConfiguredException(
                        tn.medimagetrust.api.keys.ServiceNotConfiguredException.Missing.ACTIVE_KEK);
            }
        }

        @Override
        public void refused(MedImagePrincipal who, String reason) {
            reached.add("refused:" + reason);
        }

        @Override
        public tn.medimagetrust.api.data.ImageRow importImage(MedImagePrincipal who, byte[] file, byte[] sha256,
                                                              tn.medimagetrust.dicom.DicomAuditSink sink) {
            reached.add("import");
            throw new IllegalStateException("inattendu");
        }

        @Override
        public java.util.Optional<tn.medimagetrust.api.data.ImageRow> decide(MedImagePrincipal who, UUID id,
                                                                             RoniDecision decision) {
            reached.add(decision.accepted() ? "valider" : decision.refusal().code());
            return java.util.Optional.empty();
        }

        @Override
        public java.util.Optional<tn.medimagetrust.api.data.ImageRow> find(MedImagePrincipal who, UUID id) {
            reached.add("find");
            return java.util.Optional.empty();
        }
    };
    private final ImageCalls http = new ImageCalls(service, new ProcessingQueue(Runnable::run), e -> { }).as(WHO);

    @Tag("SEC-F02")
    @Test
    @DisplayName("Import : empreinte absente ou mal formée 400, taille absente, fausse ou nulle 400, trop grande 413, type 415")
    void importHeaders() {
        String digest = ImageCalls.digest(FILE);
        String type = "application/dicom";
        for (String bad : new String[] {null, "", "sha-256=:abc:", digest + " ", "md5=:" + "A".repeat(43) + "=:"}) {
            assertEquals(400, http.post(FILE, bad, "300", type).getStatus(), String.valueOf(bad));
        }
        for (String bad : new String[] {null, "0", "-1", "299", "301", "x"}) {
            assertEquals(400, http.post(FILE, digest, bad, type).getStatus(), "taille " + bad);
        }
        for (String big : new String[] {"83886081", "999999999999999999"}) {
            assertEquals(413, http.post(FILE, digest, big, type).getStatus());
        }
        assertEquals(415, http.post(FILE, digest, "300", "application/octet-stream").getStatus());
        assertTrue(reached.isEmpty(), reached.toString());
    }

    @Test
    @DisplayName("Établissement sans KEK : 503 typé, sans Retry-After ; le fichier n'atteint pas le service")
    void notConfigured() throws Exception {
        keyMissing = true;
        MockHttpResponse r = http.post(FILE);
        assertEquals(503, r.getStatus());
        assertTrue(r.getContentAsString().contains("urn:medimage:problem:service-not-configured"));
        assertTrue(!r.getOutputHeaders().containsKey("Retry-After"));
        assertTrue(reached.isEmpty(), reached.toString());
    }

    @Tag("SEC-F03")
    @Test
    @DisplayName("SEC-F03 : empreinte différente du contenu → 422 générique, inscrite au journal, fichier non lu")
    void digestMismatch() throws Exception {
        MockHttpResponse r = http.post(FILE, ImageCalls.digest(new byte[1]), "300", "application/dicom");
        assertEquals(422, r.getStatus());
        assertEquals(List.of("refused:digest_mismatch"), reached);
        assertTrue(r.getContentAsString().contains("Requête non traitable"));
    }

    @Test
    @DisplayName("Quota atteint : décidé avant la lecture du corps, 429 typé avec l'attente ; le fichier n'atteint pas le service")
    void quotaBeforeBody() throws Exception {
        java.io.ByteArrayInputStream body = new java.io.ByteArrayInputStream(FILE);
        List<Long> asked = new ArrayList<>();
        ImageResource resource = new ImageResource(service, new ProcessingQueue(Runnable::run), e -> { },
                java.time.Clock.systemUTC(), (who, bytes) -> {
                    assertEquals(FILE.length, body.available(), "rien n'est lu avant la décision");
                    asked.add(bytes);
                    return java.util.Optional.of(java.time.Duration.ofSeconds(4_321));
                });
        jakarta.ws.rs.core.Response r = resource.importerImage(new tn.medimagetrust.common.security.TokenSecurityContext(WHO, true),
                ImageCalls.digest(FILE), "300", body);
        assertEquals(429, r.getStatus());
        assertEquals("4321", r.getHeaderString("Retry-After"));
        assertTrue(r.getEntity().toString().contains("urn:medimage:problem:import-quota-exceeded"));
        assertEquals(List.of(300L), asked);
        assertEquals(0, body.available(), "corps jeté : la réponse arrive au client");
        assertTrue(reached.isEmpty(), reached.toString());
    }

    @Tag("SEC08")
    @Test
    @DisplayName("SEC08 : trois envois en cours → 503 avec Retry-After, corps jeté sans être gardé")
    void uploadsAreBounded() {
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        ImageCalls calls = new ImageCalls(service, queue, e -> { }).as(WHO);
        java.io.ByteArrayInputStream body = new java.io.ByteArrayInputStream(FILE);
        MockHttpResponse r = queue.upload(() -> queue.upload(() -> queue.upload(() -> calls.post(body, FILE))));
        assertEquals(0, body.available(), "corps lu : la réponse arrive au client");
        assertEquals(503, r.getStatus());
        assertEquals("15", String.valueOf(r.getOutputHeaders().getFirst("Retry-After")));
        assertTrue(reached.isEmpty());
    }

    @Test
    @DisplayName("SEC08 : envoi de plus de 120 s → 408, place libérée, fichier non lu")
    void slowUpload() {
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        // Chaque lecture de l'heure avance de 121 s : le corps n'est jamais reçu à temps.
        java.util.concurrent.atomic.AtomicLong now = new java.util.concurrent.atomic.AtomicLong();
        java.time.Clock slow = new java.time.Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return java.time.ZoneOffset.UTC;
            }

            @Override
            public java.time.Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public java.time.Instant instant() {
                return java.time.Instant.ofEpochSecond(now.getAndAdd(121));
            }
        };
        ImageCalls calls = new ImageCalls(service, queue, e -> { }, slow).as(WHO);
        for (int i = 0; i <= ProcessingQueue.UPLOADS; i++) {
            assertEquals(408, calls.post(FILE).getStatus());
        }
        assertTrue(reached.isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "[]", "{}", "{\"decision\":\"valider\"}",
            "{\"decision\":\"valider\",\"aucunTexteIncruste\":false}",
            "{\"decision\":\"valider\",\"aucunTexteIncruste\":\"true\"}",
            "{\"decision\":\"valider\",\"aucunTexteIncruste\":true,\"etat\":\"marquable\"}",
            "{\"decision\":\"refuser\"}", "{\"decision\":\"refuser\",\"motif\":\"texte libre\"}",
            "{\"decision\":\"refuser\",\"motif\":\"AUTRE\"}", "{\"decision\":\"forcer\",\"motif\":\"autre\"}",
            "{\"decision\":\"refuser\",\"decision\":\"valider\",\"aucunTexteIncruste\":true}"})
    @DisplayName("SEC-M02 : décision sans attestation, motif libre, champ en trop ou en double → 400")
    void invalidDecisions(String body) {
        assertEquals(400, http.decide(UUID.randomUUID().toString(), body).getStatus());
        assertTrue(reached.isEmpty(), reached.toString());
    }

    @Test
    @DisplayName("Chaque motif de la liste fermée est accepté ; décision trop longue → 400")
    void everyRefusal() {
        for (RoniDecision.Refusal r : RoniDecision.Refusal.values()) {
            assertEquals(404, http.decide(UUID.randomUUID().toString(),
                    "{\"decision\":\"refuser\",\"motif\":\"" + r.code() + "\"}").getStatus());
        }
        assertEquals(RoniDecision.Refusal.values().length, reached.size());
        assertEquals(400, http.decide(UUID.randomUUID().toString(), " ".repeat(2000)
                + "{\"decision\":\"refuser\",\"motif\":\"autre\"}").getStatus());
    }

    @Test
    @DisplayName("SEC03 : identifiant mal formé et image inconnue → même 404")
    void unknownIdentifiers() throws Exception {
        String unknown = http.get("/images/" + UUID.randomUUID()).getContentAsString();
        assertEquals(List.of("find"), reached);
        for (String id : List.of("1-1-1-1-1", "x", "..%2F..%2Fetc")) {
            MockHttpResponse r = http.get("/images/" + id);
            assertEquals(404, r.getStatus(), id);
            assertEquals(unknown, r.getContentAsString());
        }
        assertEquals(1, reached.size());
    }
}
