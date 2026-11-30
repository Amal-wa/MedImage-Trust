package tn.medimagetrust.api.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC03")
@DisplayName("web.xml : filtre de rôles RESTEasy activé (@RolesAllowed appliqué)")
class WebXmlTest {

    @Test
    @DisplayName("resteasy.role.based.security = true")
    void roleBasedSecurityEnabled() throws IOException {
        String xml = Files.readString(Path.of("src/main/webapp/WEB-INF/web.xml")).replaceAll("\\s+", "");
        assertTrue(xml.contains("<param-name>resteasy.role.based.security</param-name><param-value>true</param-value>"),
                xml);
    }
}
