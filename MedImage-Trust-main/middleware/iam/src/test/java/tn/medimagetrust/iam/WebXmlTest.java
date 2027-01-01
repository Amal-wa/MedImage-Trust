package tn.medimagetrust.iam;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC03")
@DisplayName("web.xml : filtre de rôles RESTEasy activé (@RolesAllowed appliqué) ; aucune session HTTP")
class WebXmlTest {

    @Test
    @DisplayName("resteasy.role.based.security = true")
    void roleBasedSecurityEnabled() throws IOException {
        String xml = Files.readString(Path.of("src/main/webapp/WEB-INF/web.xml")).replaceAll("\\s+", "");
        assertTrue(xml.contains("<param-name>resteasy.role.based.security</param-name><param-value>true</param-value>"),
                xml);
    }

    @Test
    @DisplayName("Sans session : NoHttpSessionFilter sur /* pour tous les types de répartition ; session réduite au "
            + "minimum (cookie seulement, Secure, HttpOnly, 1 min)")
    void noHttpSession() throws IOException {
        String xml = Files.readString(Path.of("src/main/webapp/WEB-INF/web.xml")).replaceAll("\\s+", "");
        assertTrue(xml.contains("<filter><filter-name>sans-session</filter-name>"
                + "<filter-class>tn.medimagetrust.iam.web.NoHttpSessionFilter</filter-class>"), xml);
        assertTrue(xml.contains("<filter-mapping><filter-name>sans-session</filter-name><url-pattern>/*</url-pattern>"
                + "<dispatcher>REQUEST</dispatcher><dispatcher>FORWARD</dispatcher><dispatcher>INCLUDE</dispatcher>"
                + "<dispatcher>ERROR</dispatcher><dispatcher>ASYNC</dispatcher></filter-mapping>"), xml);
        assertTrue(xml.contains("<session-config><session-timeout>1</session-timeout><cookie-config>"
                + "<http-only>true</http-only><secure>true</secure></cookie-config>"
                + "<tracking-mode>COOKIE</tracking-mode></session-config>"), xml);
        assertEquals(xml.indexOf("<filter-mapping>"), xml.lastIndexOf("<filter-mapping>"),
                "un seul filtre déclaré : aucun ne passe avant lui");
    }
}
