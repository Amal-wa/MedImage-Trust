package tn.medimagetrust.api.rest;

import jakarta.annotation.Priority;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.ext.Provider;
import org.jboss.resteasy.spi.Dispatcher;
import org.jboss.resteasy.mock.MockDispatcherFactory;
import org.jboss.resteasy.mock.MockHttpRequest;
import org.jboss.resteasy.mock.MockHttpResponse;
import tn.medimagetrust.api.checks.CopyCheckService;
import tn.medimagetrust.api.emission.EmissionService;
import tn.medimagetrust.api.emission.ReceptionService;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.ThrowableMapper;
import tn.medimagetrust.common.error.WebApplicationExceptionMapper;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.common.web.NoStoreFilter;

import java.security.MessageDigest;
import java.time.Clock;
import java.util.Base64;

/** Appels HTTP de test vers la vraie {@link ImageResource}, sans serveur. */
public final class ImageCalls {

    private final Dispatcher dispatcher = MockDispatcherFactory.createDispatcher();
    private MedImagePrincipal who;
    private DownloadSlot slot;

    public ImageCalls(ImageService images, ProcessingQueue queue, AuditSink audit) {
        this(images, queue, audit, Clock.systemUTC());
    }

    public ImageCalls(ImageService images, ProcessingQueue queue, AuditSink audit, Clock clock) {
        dispatcher.getProviderFactory().register(new Login());
        dispatcher.getProviderFactory().register(new NoStoreFilter());
        dispatcher.getProviderFactory().register(new WebApplicationExceptionMapper());
        dispatcher.getProviderFactory().register(new ThrowableMapper());
        dispatcher.getProviderFactory().register(new NotConfiguredMapper(() -> java.util.Optional.of(audit)));
        dispatcher.getRegistry().addSingletonResource(new ImageResource(images, queue, audit, clock));
    }

    /** Ajoute l'émission et la réception ; la place d'envoi est rendue après chaque réponse, comme sur le serveur. */
    public ImageCalls with(EmissionService emissions, ReceptionService receptions, ProcessingQueue queue) {
        slot = new DownloadSlot(queue);
        dispatcher.getRegistry().addSingletonResource(new EmissionResource(emissions));
        dispatcher.getRegistry().addSingletonResource(new ReceptionResource(receptions, slot));
        return this;
    }

    /** Ajoute la vérification, l'extraction du lien et l'analyse d'une fuite. */
    public ImageCalls with(CopyCheckService checks, ProcessingQueue queue, AuditSink audit) {
        dispatcher.getRegistry().addSingletonResource(new CopyCheckResource(checks, queue, audit, Clock.systemUTC()));
        return this;
    }

    public ImageCalls as(MedImagePrincipal principal) {
        who = principal;
        return this;
    }

    public MockHttpResponse get(String path) {
        return send(request("GET", path));
    }

    /** Import conforme : type, taille et empreinte des octets envoyés. */
    public MockHttpResponse post(byte[] file) {
        return post(file, digest(file), Integer.toString(file.length), "application/dicom");
    }

    /** Import conforme de {@code file}, lu dans le flux donné. */
    public MockHttpResponse post(java.io.InputStream body, byte[] file) {
        return send(request("POST", "/images").content(body).header("Content-Type", "application/dicom")
                .header("Repr-Digest", digest(file)).header("Content-Length", Integer.toString(file.length)));
    }

    public MockHttpResponse post(byte[] file, String reprDigest, String length, String type) {
        return post("/images", file, reprDigest, length, type);
    }

    /** Envoi conforme de {@code file} vers une autre ressource. */
    public MockHttpResponse postFile(String path, byte[] file) {
        return post(path, file, digest(file), Integer.toString(file.length), "application/dicom");
    }

    public MockHttpResponse post(String path, byte[] file, String reprDigest, String length, String type) {
        MockHttpRequest r = request("POST", path).content(file).header("Content-Type", type);
        if (reprDigest != null) {
            r.header("Repr-Digest", reprDigest);
        }
        if (length != null) {
            r.header("Content-Length", length);
        }
        return send(r);
    }

    public MockHttpResponse decide(String id, String json) {
        return send(request("POST", "/images/" + id + "/decision-roni")
                .content(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)).header("Content-Type", "application/json"));
    }

    public MockHttpResponse emit(String json) {
        return send(request("POST", "/emissions").content(json.getBytes(java.nio.charset.StandardCharsets.UTF_8))
                .header("Content-Type", "application/json"));
    }

    /** Demande JSON vers une autre ressource. */
    public MockHttpResponse postJson(String path, String json) {
        return send(request("POST", path).content(json.getBytes(java.nio.charset.StandardCharsets.UTF_8))
                .header("Content-Type", "application/json"));
    }

    public static String digest(byte[] file) {
        try {
            return "sha-256=:" + Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(file)) + ":";
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static MockHttpRequest request(String method, String path) {
        try {
            return MockHttpRequest.create(method, "http://localhost" + path);
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException(e);
        }
    }

    private MockHttpResponse send(MockHttpRequest request) {
        MockHttpResponse response = new MockHttpResponse();
        dispatcher.invoke(request, response);
        if (slot != null) {
            slot.release();
        }
        return response;
    }

    @Provider
    @Priority(Priorities.AUTHENTICATION)
    private final class Login implements ContainerRequestFilter {
        @Override
        public void filter(ContainerRequestContext request) {
            request.setSecurityContext(new TokenSecurityContext(who, true));
        }
    }
}
