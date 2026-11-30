package tn.medimagetrust.common.testsupport;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.core.UriInfo;

import java.lang.reflect.Proxy;
import java.security.Principal;
import java.util.HashMap;
import java.util.Map;

/** {@link ContainerRequestContext} simulé (mandataire dynamique), sans serveur. */
public final class FakeRequest {

    public final MultivaluedMap<String, String> headers = new MultivaluedHashMap<>();
    public final Map<String, Cookie> cookies = new HashMap<>();
    public final MultivaluedMap<String, String> pathParameters = new MultivaluedHashMap<>();
    public final Map<String, Object> properties = new HashMap<>();
    public SecurityContext securityContext = ANONYMOUS;
    public Response aborted;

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

    public FakeRequest cookie(String name, String value) {
        cookies.put(name, new Cookie.Builder(name).value(value).build());
        return this;
    }

    public FakeRequest pathParam(String name, String value) {
        pathParameters.add(name, value);
        return this;
    }

    public ContainerRequestContext context() {
        UriInfo uriInfo = (UriInfo) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {UriInfo.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getPathParameters" -> pathParameters;
                    default -> throw new UnsupportedOperationException(m.getName());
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
