package tn.medimagetrust.api.rest;

import jakarta.ws.rs.container.DynamicFeature;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.FeatureContext;
import jakarta.ws.rs.ext.Provider;

/**
 * Compare chaque méthode de ressource à {@link AccessMatrix} au <b>démarrage</b> : une opération non déclarée, ou dont
 * les annotations diffèrent de la matrice, fait échouer le déploiement.
 */
@Provider
public class AccessMatrixFeature implements DynamicFeature {

    @Override
    public void configure(ResourceInfo resourceInfo, FeatureContext context) {
        AccessMatrix.validate(resourceInfo.getResourceClass(), resourceInfo.getResourceMethod());
    }
}
