package tn.medimagetrust.iam;

import jakarta.ws.rs.ApplicationPath;
import jakarta.ws.rs.core.Application;

/**
 * Application Jakarta REST du fournisseur d'identité. Le WAR est déployé sous le contexte {@code /iam}
 * ({@code WEB-INF/jboss-web.xml}), sur le même hôte virtuel qu'api ({@code /api}) : émetteur
 * {@code https://<domaine>/iam}, jeu de clés {@code https://<domaine>/iam/.well-known/jwks.json}. Points d'accès :
 * {@code /iam/oauth/authorize}, {@code /iam/oauth/token}, {@code /iam/oauth/revoke}, {@code /iam/logout},
 * {@code /iam/reauth}, {@code /iam/mfa/enroll}, {@code /iam/mfa/confirm}, {@code /iam/.well-known/jwks.json},
 * {@code /iam/.well-known/oauth-authorization-server} et la sonde {@code /iam/health}.
 */
@ApplicationPath("/")
public class IamApplication extends Application {
}
