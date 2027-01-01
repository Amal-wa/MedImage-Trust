package tn.medimagetrust.common.testsupport;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.AbstractMultivaluedMap;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.core.UriInfo;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.security.Principal;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** {@link ContainerRequestContext} simulé (mandataire dynamique), sans serveur. */
public final class FakeRequest {

    /** En-têtes insensibles à la casse, comme ceux d'un vrai conteneur (RFC 9110 §5.1). */
    public final MultivaluedMap<String, String> headers =
            new AbstractMultivaluedMap<>(new TreeMap<>(String.CASE_INSENSITIVE_ORDER)) { };
    public final Map<String, Cookie> cookies = new HashMap<>();
    public final MultivaluedMap<String, String> pathParameters = new MultivaluedHashMap<>();
    public final Map<String, Object> properties = new HashMap<>();
    public SecurityContext securityContext = ANONYMOUS;
    public Response aborted;
    /** Chemin brut de la requête (tel que reçu, non normalisé). */
    public String path = "/api/whoami";
    /** Méthodes de {@link UriInfo} appelées par le code testé. */
    public final List<String> uriInfoCalls = new ArrayList<>();

    /** Contexte initial du conteneur : pas de principal, connexion HTTPS. */
    public static final SecurityContext ANONYMOUS = new SecurityContext() {
        @Override
        public Principal getUserPrincipal() {
            return null;
        }

        @Override
        public boolean isUserInRole(String role) {
            return false;
        }

        @Override
        public boolean isSecure() {
            return true;
        }

        @Override
        public String getAuthenticationScheme() {
            return null;
        }
    };

    public FakeRequest header(String name, String value) {
        headers.add(name, value);
        return this;
    }

    /** Cookie analysé par le conteneur, et l'en-tête {@code Cookie} brut correspondant. */
    public FakeRequest cookie(String name, String value) {
        cookies.put(name, new Cookie.Builder(name).value(value).build());
        headers.add(HttpHeaders.COOKIE, name + "=" + value);
        return this;
    }

    public FakeRequest path(String rawPath) {
        this.path = rawPath;
        return this;
    }

    public FakeRequest pathParam(String name, String value) {
        pathParameters.add(name, value);
        return this;
    }

    public ContainerRequestContext context() {
        UriInfo uriInfo = (UriInfo) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {UriInfo.class},
                (p, m, a) -> {
                    uriInfoCalls.add(m.getName());
                    return switch (m.getName()) {
                        case "getPathParameters" -> pathParameters;
                        case "getPath" -> path;
                        case "getRequestUri", "getAbsolutePath" -> URI.create("https://api.medimage.localhost" + path);
                        default -> throw new UnsupportedOperationException(m.getName());
                    };
                });
        return (ContainerRequestContext) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {ContainerRequestContext.class}, (p, m, a) -> switch (m.getName()) {
                    case "getHeaders" -> headers;
                    case "getHeaderString" -> headers.containsKey((String) a[0])
                            ? String.join(",", headers.get((String) a[0])) : null;
                    case "getCookies" -> cookies;
                    case "getUriInfo" -> uriInfo;
                    case "getSecurityContext" -> securityContext;
                    case "setSecurityContext" -> {
                        securityContext = (SecurityContext) a[0];
                        yield null;
                    }
                    case "abortWith" -> {
                        aborted = (Response) a[0];
                        yield null;
                    }
                    case "getProperty" -> properties.get((String) a[0]);
                    case "setProperty" -> {
                        properties.put((String) a[0], a[1]);
                        yield null;
                    }
                    case "toString" -> "FakeRequest";
                    case "hashCode" -> System.identityHashCode(p);
                    case "equals" -> p == a[0];
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }
}
