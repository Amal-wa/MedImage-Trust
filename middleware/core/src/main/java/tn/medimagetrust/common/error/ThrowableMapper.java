package tn.medimagetrust.common.error;

import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.log.SafeLog;

/**
 * Toute autre exception → 500 « Erreur interne ». La cause complète est écrite dans le journal par {@link SafeLog},
 * avec l'identifiant de corrélation ; elle n'est jamais renvoyée au client.
 */
@Provider
public class ThrowableMapper implements ExceptionMapper<Throwable> {

    @Override
    public Response toResponse(Throwable exception) {
        SafeLog.errorWithCause("Erreur interne non traitée", exception);
        return Problems.response(500);
    }
}
