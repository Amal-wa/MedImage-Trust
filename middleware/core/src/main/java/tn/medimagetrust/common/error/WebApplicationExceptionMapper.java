package tn.medimagetrust.common.error;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.log.SafeLog;

/**
 * {@link WebApplicationException} → son statut, avec un titre générique par statut (RFC 9457). Le message et l'entité
 * de l'exception ne sont jamais repris.
 *
 * <p>Seuls trois en-têtes sûrs de la réponse d'origine sont conservés : {@code WWW-Authenticate}, {@code Allow} et
 * {@code Retry-After}.</p>
 *
 * <p>Refus de rôle sans authentification : le filtre de rôles de RESTEasy ({@code @RolesAllowed}) lève un 403 même
 * quand la requête n'a pas de jeton. Sans principal, ce 403 devient un <b>401</b> avec
 * {@code WWW-Authenticate: Bearer} (RFC 6750 §3).</p>
 */
@Provider
public class WebApplicationExceptionMapper implements ExceptionMapper<WebApplicationException> {

    @Context
    SecurityContext securityContext;

    @Override
    public Response toResponse(WebApplicationException exception) {
        Response original = exception.getResponse();
        int status = original == null ? 500 : Problems.errorStatus(original.getStatus());
        if (status == 403 && !authenticated()) {
            return Problems.unauthorized("Bearer");
        }
        if (status >= 500) {
            SafeLog.errorWithCause("Erreur serveur {0}", exception, status);
        }
        Response.ResponseBuilder builder = Problems.builder(status, Problem.ABOUT_BLANK);
        if (original != null) {
            for (String header : new String[] {HttpHeaders.WWW_AUTHENTICATE, HttpHeaders.ALLOW, HttpHeaders.RETRY_AFTER}) {
                String value = original.getHeaderString(header);
                if (value != null) {
                    builder.header(header, value);
                }
            }
        }
        return builder.build();
    }

    private boolean authenticated() {
        try {
            return securityContext != null && securityContext.getUserPrincipal() != null;
        } catch (RuntimeException e) {
            return false;
        }
    }
}
