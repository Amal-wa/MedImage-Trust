package tn.medimagetrust.iam.data;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import jakarta.persistence.Entity;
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
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Les {@code persistence.xml} d'iam et d'api et la définition hors serveur ({@link IamPersistence}) décrivent les mêmes
 * unités : mêmes entités, mêmes réglages (aucune connexion au démarrage, aucune action sur le schéma), JTA, mêmes
 * noms JNDI qu'avant le passage à Jakarta Data. Toute entité du code de production est déclarée dans l'unité iam.
 */
@DisplayName("persistence.xml : unités iam et revocation, JTA, sources JNDI, réglages, entités")
class PersistenceXmlTest {

    private static final Path IAM_XML = Path.of("src", "main", "resources", "META-INF", "persistence.xml");
    private static final Path API_XML = Path.of("..", "api", "src", "main", "resources", "META-INF",
            "persistence.xml");

    /** Une unité telle que décrite par le fichier. */
    record Unit(String transactionType, String dataSource, List<String> classes, boolean excludeUnlisted,
                Map<String, String> properties) {
    }

    private static Map<String, Unit> units(Path file) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setNamespaceAware(true);
        Document d = f.newDocumentBuilder().parse(file.toFile());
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
                    "true".equals(u.getElementsByTagNameNS("*", "exclude-unlisted-classes").item(0)
                            .getTextContent().trim()), props));
        }
        return out;
    }

    private static List<String> names(List<Class<?>> classes) {
        return classes.stream().map(Class::getName).toList();
    }

    @Test
    @DisplayName("iam : unités iam (MedImageIamDS) et revocation (MedImageDS), JTA, mêmes entités et réglages "
            + "qu'IamPersistence")
    void iamUnits() throws Exception {
        Map<String, Unit> u = units(IAM_XML);
        assertEquals(Set.of("iam", "revocation"), u.keySet());
        assertEquals(new Unit("JTA", "java:jboss/datasources/MedImageIamDS", names(IamPersistence.ENTITIES), true,
                IamPersistence.PROPERTIES), new Unit(u.get("iam").transactionType(), u.get("iam").dataSource(),
                u.get("iam").classes(), u.get("iam").excludeUnlisted(), Map.copyOf(u.get("iam").properties())));
        assertEquals(new Unit("JTA", "java:jboss/datasources/MedImageDS", names(IamPersistence.REVOCATION_ENTITIES),
                true, IamPersistence.PROPERTIES), withCopiedProperties(u.get("revocation")));
    }

    @Test
    @DisplayName("api : unité revocation identique à celle d'iam (lecture seule de revoked_token) ; les autres unités "
            + "d'api (api, audit : registres métier) sont vérifiées par ApiPersistenceXmlTest d'api")
    void apiUnit() throws Exception {
        Map<String, Unit> api = units(API_XML);
        assertEquals(Set.of("revocation", "api", "audit"), api.keySet());
        assertEquals(withCopiedProperties(units(IAM_XML).get("revocation")), withCopiedProperties(api.get("revocation")));
    }

    @Test
    @DisplayName("Réglages : aucune action sur le schéma, aucun accès JDBC au démarrage, dialecte PostgreSQL déclaré")
    void settings() {
        assertEquals("none", IamPersistence.PROPERTIES.get("hibernate.hbm2ddl.auto"));
        assertEquals("none", IamPersistence.PROPERTIES.get("jakarta.persistence.schema-generation.database.action"));
        assertEquals("false", IamPersistence.PROPERTIES.get("hibernate.boot.allow_jdbc_metadata_access"));
        assertEquals("org.hibernate.dialect.PostgreSQLDialect", IamPersistence.PROPERTIES.get("hibernate.dialect"));
    }

    @Test
    @DisplayName("Toute classe @Entity du code de production (core et iam) est déclarée dans l'unité iam")
    void everyEntityDeclared() {
        Set<String> entities = new TreeSet<>();
        for (JavaClass c : new ClassFileImporter().withImportOption(new ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust")) {
            if (c.isAnnotatedWith(Entity.class)) {
                entities.add(c.getName());
            }
        }
        assertEquals(new TreeSet<>(names(IamPersistence.ENTITIES)), entities);
    }

    private static Unit withCopiedProperties(Unit u) {
        return new Unit(u.transactionType(), u.dataSource(), u.classes(), u.excludeUnlisted(),
                Map.copyOf(u.properties()));
    }
}
