package tn.medimagetrust.iam.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import jakarta.servlet.http.HttpSession;

import java.io.IOException;
import java.util.Locale;

/**
 * iam sans état : <b>aucune session HTTP</b>, sur toutes les requêtes ({@code web.xml}, {@code /*}, tous les types
 * de répartition). Le conteneur ne crée une session (et son cookie {@code JSESSIONID}) que si le code la demande ;
 * ce filtre rend cette demande impossible :
 *
 * <ul>
 *   <li>{@code getSession()} et {@code getSession(true)} lèvent {@link IllegalStateException} (la requête échoue :
 *       échec fermé, jamais une session créée en silence) ; {@code getSession(false)} rend toujours {@code null} ;
 *       {@code changeSessionId()} lève aussi ;</li>
 *   <li>un cookie {@code JSESSIONID} ajouté à la réponse ({@code addCookie}, ou en-tête {@code Set-Cookie} écrit à la
 *       main) est refusé de même.</li>
 * </ul>
 *
 * <p>Aucune classe d'iam ni de core n'appelle {@code getSession} (règle 15 de {@code IamArchitectureTest}) : ce filtre
 * est la garantie à l'exécution, pour le code des bibliothèques. Tout l'état d'une connexion est dans les jetons
 * chiffrés et dans la base (liste de révocation, compteurs) : n'importe quelle instance sert n'importe quelle
 * requête.</p>
 */
public class NoHttpSessionFilter extends HttpFilter {

    /** Nom du cookie de session des conteneurs Servlet (Undertow compris). */
    public static final String SESSION_COOKIE = "JSESSIONID";

    @Override
    protected void doFilter(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        chain.doFilter(new NoSessionRequest(request), new NoSessionResponse(response));
    }

    /** Requête sans session possible. */
    static final class NoSessionRequest extends HttpServletRequestWrapper {

        NoSessionRequest(HttpServletRequest request) {
            super(request);
        }

        @Override
        public HttpSession getSession() {
            throw new IllegalStateException("iam est sans état : aucune session HTTP");
        }

        @Override
        public HttpSession getSession(boolean create) {
            if (create) {
                throw new IllegalStateException("iam est sans état : aucune session HTTP");
            }
            return null;
        }

        @Override
        public String changeSessionId() {
            throw new IllegalStateException("iam est sans état : aucune session HTTP");
        }

        @Override
        public boolean isRequestedSessionIdValid() {
            return false;
        }
    }

    /** Réponse qui refuse tout cookie de session. */
    static final class NoSessionResponse extends HttpServletResponseWrapper {

        NoSessionResponse(HttpServletResponse response) {
            super(response);
        }

        @Override
        public void addCookie(Cookie cookie) {
            if (cookie != null && SESSION_COOKIE.equalsIgnoreCase(cookie.getName())) {
                throw new IllegalStateException("iam est sans état : aucun cookie de session");
            }
            super.addCookie(cookie);
        }

        @Override
        public void addHeader(String name, String value) {
            refuseSessionCookie(name, value);
            super.addHeader(name, value);
        }

        @Override
        public void setHeader(String name, String value) {
            refuseSessionCookie(name, value);
            super.setHeader(name, value);
        }

        private static void refuseSessionCookie(String name, String value) {
            if (name != null && value != null && "set-cookie".equals(name.toLowerCase(Locale.ROOT))
                    && value.stripLeading().toUpperCase(Locale.ROOT).startsWith(SESSION_COOKIE + "=")) {
                throw new IllegalStateException("iam est sans état : aucun cookie de session");
            }
        }
    }
}
