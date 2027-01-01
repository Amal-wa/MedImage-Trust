package tn.medimagetrust.iam.rest;

import jakarta.annotation.Priority;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.servlet.http.HttpServletRequest;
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
import tn.medimagetrust.common.error.WebApplicationExceptionMapper;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.RecentAuthenticationFilter;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.io.StringReader;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Ressources des comptes et de l'activation derrière RESTEasy, avec les filtres du déploiement (rôle, {@code @RolesAllowed},
 * ré-authentification). Seule l'authentification est remplacée : l'appelant est posé par le test.
 */
final class AccountApi {

    /** Réponse. */
    record Answer(int status, String body, String challenge, String cacheControl) {
        JsonObject json() {
            try (var reader = Json.createReader(new StringReader(body))) {
                return reader.readObject();
            }
        }

        /** Type du problème (RFC 9457). */
        String type() {
            return json().getString("type");
        }
    }

    private final IamFixture f;
    private final Dispatcher dispatcher = MockDispatcherFactory.createDispatcher();
    private MedImagePrincipal caller;
    /** Origine de l'appel à l'activation ; null : absente. */
    String origin = IamFixture.ORIGIN;
    String clientIp = "198.51.100.7";
    /** Cookie de rafraîchissement joint à l'appel ; null : aucun. */
    String refreshCookie;

    AccountApi(IamFixture f) {
        this.f = f;
        var providers = dispatcher.getProviderFactory();
        providers.register(new RoleBasedSecurityFeature());
        providers.register(new FakeAuthentication());
        providers.register(new AdminOnlyFilter(() -> Optional.of(f.audit), f.clock));
        providers.register(new RecentAuthenticationFilter(new CurrentResource(), () -> Optional.of(f.audit), f.clock));
        providers.register(new WebApplicationExceptionMapper());
        dispatcher.getRegistry().addSingletonResource(new AccountResource(f.components));
        dispatcher.getRegistry().addSingletonResource(new ActivationResource(f.components));
    }

    /** Appelant : ce compte, avec ces rôles dans son jeton, authentifié à l'instant. */
    AccountApi as(UUID tenant, UUID id, String... roles) {
        return as(tenant, id, f.clock.instant(), roles);
    }

    AccountApi as(UUID tenant, UUID id, Instant authTime, String... roles) {
        caller = new MedImagePrincipal(id.toString(), tenant, Set.of(roles), "H1", authTime, List.of("pwd", "otp"),
                UUID.randomUUID().toString());
        return this;
    }

    AccountApi anonymous() {
        caller = null;
        return this;
    }

    Answer get(String path) {
        return call("GET", path, null);
    }

    Answer post(String path, String body) {
        return call("POST", path, body);
    }

    Answer call(String method, String path, String body) {
        try {
            MockHttpRequest request = MockHttpRequest.create(method, "http://localhost" + path);
            if (body != null) {
                request.content(body.getBytes(StandardCharsets.UTF_8)).header("Content-Type", "application/json");
            }
            if (origin != null) {
                request.header("Origin", origin);
            }
            if (refreshCookie != null) {
                request.header("Cookie", "__Host-mit-refresh=" + refreshCookie);
            }
            dispatcher.getDefaultContextObjects().put(HttpServletRequest.class, TestSupport.connection(clientIp));
            MockHttpResponse response = new MockHttpResponse();
            dispatcher.invoke(request, response);
            Object challenge = response.getOutputHeaders().getFirst("WWW-Authenticate");
            Object cache = response.getOutputHeaders().getFirst("Cache-Control");
            return new Answer(response.getStatus(), response.getContentAsString(),
                    challenge == null ? null : challenge.toString(), cache == null ? null : cache.toString());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Provider
    @Priority(Priorities.AUTHENTICATION)
    private final class FakeAuthentication implements ContainerRequestFilter {
        @Override
        public void filter(ContainerRequestContext request) {
            request.setSecurityContext(caller == null ? TokenSecurityContext.anonymous(true)
                    : new TokenSecurityContext(caller, true));
        }
    }

    /** Ressource en cours, vue du filtre de ré-authentification. */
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
}
