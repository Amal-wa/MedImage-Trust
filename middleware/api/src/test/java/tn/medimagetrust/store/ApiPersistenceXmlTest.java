package tn.medimagetrust.store;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * Le {@code persistence.xml} d'api et {@link ApiPersistence} décrivent les mêmes unités {@code api} et {@code audit} :
 * JTA, sources JNDI {@code MedImageDS} et {@code MedImageAuditDS}, mêmes entités dans le même ordre, mêmes réglages
 * (aucune connexion au démarrage, aucune action sur le schéma, format JSON texte).
 */
@DisplayName("persistence.xml d'api : unités api et audit = ApiPersistence")
class ApiPersistenceXmlTest {

    private static final Path XML = Path.of("src", "main", "resources", "META-INF", "persistence.xml");

    record Unit(String transactionType, String dataSource, List<String> classes, String excludeUnlisted,
                Map<String, String> properties) {
    }

    private static Map<String, Unit> units() throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setNamespaceAware(true);
        Document d = f.newDocumentBuilder().parse(XML.toFile());
        Map<String, Unit> out = new LinkedHashMap<>();
        NodeList list = d.getElementsByTagNameNS("*", "persistence-unit");
        for (int i = 0; i < list.getLength(); i++) {
            Element u = (Element) list.item(i);
            List<String> classes = new ArrayList<>();
            NodeList cs = u.getElementsByTagNameNS("*", "class");
            for (int k = 0; k < cs.getLength(); k++) {
                classes.add(cs.item(k).getTextContent().trim());
            }
            Map<String, String> props = new LinkedHashMap<>();
            NodeList ps = u.getElementsByTagNameNS("*", "property");
            for (int k = 0; k < ps.getLength(); k++) {
                Element p = (Element) ps.item(k);
                props.put(p.getAttribute("name"), p.getAttribute("value"));
            }
            out.put(u.getAttribute("name"), new Unit(u.getAttribute("transaction-type"),
                    u.getElementsByTagNameNS("*", "jta-data-source").item(0).getTextContent().trim(), classes,
                    u.getElementsByTagNameNS("*", "exclude-unlisted-classes").item(0).getTextContent().trim(),
                    Map.copyOf(props)));
        }
        return out;
    }

    private static List<String> names(List<Class<?>> classes) {
        return classes.stream().map(Class::getName).toList();
    }

    @Test
    @DisplayName("Unité api : MedImageDS, les 10 entités des registres, réglages d'ApiPersistence")
    void apiUnit() throws Exception {
        Unit u = units().get(ApiPersistence.UNIT);
        assertNotNull(u);
        assertEquals(new Unit("JTA", "java:jboss/datasources/MedImageDS", names(ApiPersistence.ENTITIES), "true",
                ApiPersistence.PROPERTIES), u);
        assertEquals(10, ApiPersistence.ENTITIES.size());
    }

    @Test
    @DisplayName("Unité audit : MedImageAuditDS, alertes et paramètres seulement, réglages d'ApiPersistence")
    void auditUnit() throws Exception {
        Unit u = units().get(ApiPersistence.AUDIT_UNIT);
        assertNotNull(u);
        assertEquals(new Unit("JTA", "java:jboss/datasources/MedImageAuditDS", names(ApiPersistence.AUDIT_ENTITIES),
                "true", ApiPersistence.PROPERTIES), u);
    }

    @Test
    @DisplayName("Réglages : aucune action sur le schéma, aucun accès JDBC au démarrage")
    void reglages() {
        assertEquals("none", ApiPersistence.PROPERTIES.get("hibernate.hbm2ddl.auto"));
        assertEquals("none", ApiPersistence.PROPERTIES.get("jakarta.persistence.schema-generation.database.action"));
        assertEquals("false", ApiPersistence.PROPERTIES.get("hibernate.boot.allow_jdbc_metadata_access"));
    }
}
