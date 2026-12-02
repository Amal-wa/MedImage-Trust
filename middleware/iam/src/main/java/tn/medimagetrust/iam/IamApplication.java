package tn.medimagetrust.iam;

import jakarta.ws.rs.ApplicationPath;
import jakarta.ws.rs.core.Application;

/**
 * Application Jakarta REST du fournisseur d'identité. Le WAR est servi à la racine de son propre hôte virtuel
 * {@code iam-host}, alias {@code iam.<domaine>} (dossier v2.6, §7.1), distinct de l'hôte d'api
 * ({@code api.<domaine>}) : émetteur {@code https://iam.<domaine>}, jeu de clés
 * {@code https://iam.<domaine>/.well-known/jwks.json}. Points d'accès : {@code /oauth/authorize},
 * {@code /oauth/token}, {@code /oauth/revoke}, {@code /logout}, {@code /reauth}, {@code /mfa/enroll},
 * {@code /mfa/confirm}, {@code /.well-known/jwks.json}, {@code /.well-known/oauth-authorization-server} (RFC 8414)
 * et la sonde {@code /health}.
 */
@ApplicationPath("/")
public class IamApplication extends Application {
}
