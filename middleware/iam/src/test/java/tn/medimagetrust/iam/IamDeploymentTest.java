package tn.medimagetrust.iam;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * iam sur son propre hôte virtuel {@code iam-host} (alias {@code iam.<domaine>}, dossier v2.6, §7.1), à la racine :
 * c'est l'attribut {@code default-web-module} de l'hôte (scripts/wildfly/add-api.cli appliqué avec les propriétés
 * {@code iam.api.*}) qui l'y place, comme api sur {@code api-host}. Aucun {@code jboss-web.xml} ne doit le rattacher à
 * un autre hôte ni à un autre contexte. Que iam ne réponde pas sur l'hôte d'api (et inversement) est vérifié sur un
 * WildFly réel par le test de fumée de scripts/deploy.sh.
 */
@DisplayName("Déploiement d'iam : hôte iam-host à la racine, aucun jboss-web.xml ; sonde /health")
class IamDeploymentTest {

    @Test
    void ownHostAtRoot() {
        assertFalse(Files.exists(Path.of("src/main/webapp/WEB-INF/jboss-web.xml")),
                "jboss-web.xml placerait iam sur un autre hôte ou sous un contexte : il doit rester absent");
        assertEquals("/", IamApplication.class.getAnnotation(jakarta.ws.rs.ApplicationPath.class).value());
        assertEquals("/health", HealthResource.class.getAnnotation(jakarta.ws.rs.Path.class).value(),
                "sonde publique https://iam.<domaine>/health");
    }
}
