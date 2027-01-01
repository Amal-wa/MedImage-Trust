package tn.medimagetrust.api.data;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import jakarta.persistence.Entity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import tn.medimagetrust.common.data.LocalPersistence;

import javax.xml.parsers.DocumentBuilderFactory;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;

@DisplayName("persistence.xml d'api : l'unité api est la même que hors serveur (entités, réglages, JTA)")
class ApiPersistenceXmlTest {

    private static Element unit() throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setNamespaceAware(true);
        NodeList units = f.newDocumentBuilder()
                .parse(Path.of("src", "main", "resources", "META-INF", "persistence.xml").toFile())
                .getElementsByTagNameNS("*", "persistence-unit");
        for (int i = 0; i < units.getLength(); i++) {
            Element u = (Element) units.item(i);
            if (ApiPersistence.UNIT.equals(u.getAttribute("name"))) {
                return u;
            }
        }
        throw new AssertionError("unité api absente");
    }

    @Test
    @DisplayName("Entités, réglages, source JNDI et transactions JTA")
    void sameDefinition() throws Exception {
        Element u = unit();
        assertEquals("JTA", u.getAttribute("transaction-type"));
        assertEquals("java:jboss/datasources/MedImageDS",
                u.getElementsByTagNameNS("*", "jta-data-source").item(0).getTextContent().strip());
        assertEquals("true", u.getElementsByTagNameNS("*", "exclude-unlisted-classes").item(0).getTextContent().strip());

        List<String> classes = new ArrayList<>();
        NodeList cs = u.getElementsByTagNameNS("*", "class");
        for (int i = 0; i < cs.getLength(); i++) {
            classes.add(cs.item(i).getTextContent().strip());
        }
        assertEquals(ApiPersistence.ENTITIES.stream().map(Class::getName).toList(), classes);

        Map<String, String> properties = new HashMap<>();
        NodeList ps = u.getElementsByTagNameNS("*", "property");
        for (int i = 0; i < ps.getLength(); i++) {
            Element p = (Element) ps.item(i);
            properties.put(p.getAttribute("name"), p.getAttribute("value"));
        }
        assertEquals(LocalPersistence.PROPERTIES, properties);
    }

    @Test
    @DisplayName("Toute classe @Entity d'api est déclarée dans l'unité")
    void everyEntityDeclared() {
        TreeSet<String> found = new TreeSet<>();
        for (JavaClass c : new ClassFileImporter().withImportOption(new ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust.api")) {
            if (c.isAnnotatedWith(Entity.class)) {
                found.add(c.getName());
            }
        }
        assertEquals(new TreeSet<>(ApiPersistence.ENTITIES.stream().map(Class::getName).toList()), found);
    }
}
