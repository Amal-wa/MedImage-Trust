package tn.medimagetrust.common.log;

import jakarta.annotation.Priority;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.container.PreMatching;
import jakarta.ws.rs.ext.Provider;

import java.util.List;

/**
 * Identifiant de corrélation de chaque requête.
 *
 * <ul>
 *   <li>Requête : l'en-tête {@code X-Correlation-ID} est repris seulement s'il est unique et conforme à
 *       {@code ^[A-Za-z0-9-]{8,64}$} ; sinon un UUID aléatoire est généré. L'identifiant est placé dans la propriété
 *       {@link Correlation#PROPERTY} de la requête et dans {@link Correlation#current()} pour le fil courant.</li>
 *   <li>Réponse : l'identifiant est renvoyé dans {@code X-Correlation-ID}, puis retiré du fil.</li>
 * </ul>
 *
 * Avant correspondance ({@link PreMatching}) : une requête vers une ressource inexistante a aussi son identifiant.
 */
@Provider
@PreMatching
@Priority(Priorities.AUTHENTICATION - 100)
public class CorrelationIdFilter implements ContainerRequestFilter, ContainerResponseFilter {

    @Override
    public void filter(ContainerRequestContext request) {
        List<String> received = request.getHeaders().get(Correlation.HEADER);
        String id = received != null && received.size() == 1 && Correlation.isAcceptable(received.get(0))
                ? received.get(0)
                : Correlation.newId();
        request.setProperty(Correlation.PROPERTY, id);
        Correlation.set(id);
    }

    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        try {
            Object property = request.getProperty(Correlation.PROPERTY);
            String id = property instanceof String s && Correlation.isAcceptable(s) ? s : Correlation.current();
            if (Correlation.isAcceptable(id)) {
                response.getHeaders().putSingle(Correlation.HEADER, id);
            }
        } finally {
            Correlation.clear();
        }
    }
}
