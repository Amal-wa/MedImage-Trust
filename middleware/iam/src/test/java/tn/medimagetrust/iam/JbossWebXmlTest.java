package tn.medimagetrust.iam;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** iam sous le contexte /iam, sur l'hôte virtuel d'api (même hôte : cookies sans Domain). */
@DisplayName("jboss-web.xml : contexte /iam sur l'hôte api-host ; application à la racine du contexte")
class JbossWebXmlTest {

    @Test
    void contextAndHost() throws IOException {
        String xml = Files.readString(Path.of("src/main/webapp/WEB-INF/jboss-web.xml"), StandardCharsets.UTF_8)
                .replaceAll("\\s+", "");
        assertTrue(xml.contains("<context-root>/iam</context-root>"), xml);
        assertTrue(xml.contains("<virtual-host>api-host</virtual-host>"), xml);
        assertEquals("/", IamApplication.class.getAnnotation(jakarta.ws.rs.ApplicationPath.class).value());
        assertEquals("/health", HealthResource.class.getAnnotation(jakarta.ws.rs.Path.class).value(),
                "sonde publique /iam/health");
    }
}
