package tn.medimagetrust.common.security;

import jakarta.ws.rs.container.DynamicFeature;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.FeatureContext;
import jakarta.ws.rs.ext.Provider;

/**
 * Validation au <b>démarrage</b> des annotations {@link RequireAttribute} et {@link RequireRecentAuth} : Jakarta REST
 * appelle {@link #configure} pour chaque méthode de ressource lors du déploiement ; une annotation mal formée lève
 * {@link IllegalStateException} et le déploiement échoue, au lieu d'échouer à la première requête.
 */
@Provider
public class SecurityAnnotationsFeature implements DynamicFeature {

    @Override
    public void configure(ResourceInfo resourceInfo, FeatureContext context) {
        SecurityAnnotations.validate(resourceInfo.getResourceClass(), resourceInfo.getResourceMethod());
    }
}
