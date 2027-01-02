package tn.medimagetrust.iam;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethodCall;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaModifier;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PATCH;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;

import javax.sql.DataSource;
import java.lang.annotation.Annotation;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.List;
import java.util.Random;
import tn.medimagetrust.iam.web.NoHttpSessionFilter;

import tn.medimagetrust.common.token.AccessTokenVerifier;

import java.time.Clock;
import java.util.function.Function;
import java.util.function.Predicate;

import static com.tngtech.archunit.base.DescribedPredicate.not;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.assignableTo;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAPackage;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAnyPackage;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.GeneralCodingRules.NO_CLASSES_SHOULD_ACCESS_STANDARD_STREAMS;

/**
 * Tests d'architecture du module iam : règles 1 (refus par défaut), 6 (rien ne dépend de iam ; iam ne dépend que de
 * core ; core ne dépend ni d'api ni d'iam), 7 (pas de sortie standard), 8 (pas de {@code java.util.Random}), 13
 * (journal par SafeLog seulement) et 14 (données par Jakarta Data seulement) de {@code ArchitectureTest} du module api. Les règles sont recopiées : un WAR ne peut
 * pas dépendre des tests d'un autre WAR. Règle 15, propre à iam : aucune session HTTP (iam sans état).
 * Règles 16 (vérificateur de jetons par tenant) et 17 (aucune classe {@code InMemory…}) : communes avec api.
 *
 * <p>Classes analysées : celles du WAR d'iam et de core. L'outil de migration ({@code tn.medimagetrust.db}, module
 * {@code db}) est sur le chemin des tests d'iam (portée test, configuration Flyway de {@code PostgresSupport}) mais
 * n'entre pas dans le WAR : c'est un programme en ligne de commande, dont la sortie standard est l'interface ; il est
 * écarté par {@link HorsWar}.</p>
 */
@AnalyzeClasses(packages = "tn.medimagetrust",
        importOptions = {ImportOption.DoNotIncludeTests.class, IamArchitectureTest.HorsWar.class})
class IamArchitectureTest {

    /** Écarte l'outil de migration ({@code tn.medimagetrust.db}), qui n'est pas dans le WAR d'iam. */
    static final class HorsWar implements ImportOption {
        @Override
        public boolean includes(com.tngtech.archunit.core.importer.Location location) {
            return !location.contains("/tn/medimagetrust/db/");
        }
    }

    private static final List<Class<? extends Annotation>> HTTP_METHODS =
            List.of(GET.class, POST.class, PUT.class, DELETE.class, PATCH.class);
    private static final List<Class<? extends Annotation>> SECURITY =
            List.of(RolesAllowed.class, PermitAll.class, DenyAll.class);

    private static final DescribedPredicate<JavaMethod> RESOURCE_METHOD =
            new DescribedPredicate<>("sont des méthodes de ressource REST (publiques d'une classe @Path, ou @GET/@POST/@PUT/@DELETE/@PATCH)") {
                @Override
                public boolean test(JavaMethod m) {
                    boolean http = HTTP_METHODS.stream().anyMatch(m::isAnnotatedWith);
                    boolean publicInPathClass = m.getOwner().isAnnotatedWith(Path.class)
                            && m.getModifiers().contains(JavaModifier.PUBLIC);
                    return http || publicInPathClass;
                }
            };

    private static final ArchCondition<JavaMethod> SECURED =
            new ArchCondition<>("porter @RolesAllowed, @PermitAll ou @DenyAll, sur elles-mêmes ou sur leur classe") {
                @Override
                public void check(JavaMethod m, ConditionEvents events) {
                    boolean ok = SECURITY.stream()
                            .anyMatch(a -> m.isAnnotatedWith(a) || m.getOwner().isAnnotatedWith(a));
                    if (!ok) {
                        events.add(SimpleConditionEvent.violated(m, m.getFullName()
                                + " n'a ni @RolesAllowed, ni @PermitAll, ni @DenyAll (refus par défaut)"));
                    }
                }
            };

    /** Règle 1 — refus par défaut. */
    @ArchTest
    static final ArchRule R1_REFUS_PAR_DEFAUT = methods().that(RESOURCE_METHOD).should(SECURED)
            .because("refus par défaut : une ressource non annotée rend la CI rouge");

    /** Règle 6 — rien ne dépend de iam (en particulier pas le code commun de core). */
    @ArchTest
    static final ArchRule R6_RIEN_NE_DEPEND_DE_IAM = noClasses().that().resideOutsideOfPackage("tn.medimagetrust.iam..")
            .should().dependOnClassesThat().resideInAPackage("tn.medimagetrust.iam..")
            .because("iam est en haut du graphe : rien ne dépend de lui");

    /**
     * Règle 6 — iam ne dépend que de core : jamais du code d'api (un WAR ne dépend pas d'un autre WAR). Interdiction
     * par complément : tout {@code tn.medimagetrust..} hors de {@code common} (core) et d'{@code iam} est du code d'api,
     * donc refusé, y compris un package d'api créé plus tard (l'ancienne liste oubliait stego et dicom). Prouvée par
     * {@code IamArchitectureRuleSelfTest}.
     */
    @ArchTest
    static final ArchRule R6_IAM_NE_DEPEND_PAS_DE_API = noClasses().that().resideInAPackage("tn.medimagetrust.iam..")
            .should().dependOnClassesThat(resideInAPackage("tn.medimagetrust..")
                    .and(not(resideInAnyPackage("tn.medimagetrust.common..", "tn.medimagetrust.iam.."))))
            .because("ce que iam partage avec api va dans core, jamais copié ni importé d'un autre WAR");

    /** Règle 6 — le code commun (core) ne dépend ni d'api ni d'iam : seulement de lui-même dans tn.medimagetrust. */
    @ArchTest
    static final ArchRule R6_COMMUN_ISOLE = noClasses().that().resideInAPackage("tn.medimagetrust.common..")
            .should().dependOnClassesThat(new DescribedPredicate<JavaClass>("sont du projet hors de common") {
                @Override
                public boolean test(JavaClass c) {
                    return c.getPackageName().startsWith("tn.medimagetrust")
                            && !c.getPackageName().startsWith("tn.medimagetrust.common");
                }
            })
            .because("core est partagé par api et iam : il ne dépend ni d'api ni d'iam");

    /** Règle 7 — ni System.out, ni System.err, ni printStackTrace() en production. */
    @ArchTest
    static final ArchRule R7_PAS_DE_SORTIE_STANDARD = NO_CLASSES_SHOULD_ACCESS_STANDARD_STREAMS
            .because("aucune sortie standard ni trace de pile en production : journalisation contrôlée (SEC07)");

    /** Règle 8 — java.util.Random interdit dans tout le code de production : seul SecureRandom est accepté. */
    @ArchTest
    static final ArchRule R8_PAS_DE_RANDOM = noClasses().that().resideInAPackage("tn.medimagetrust..")
            .should().dependOnClassesThat(assignableTo(Random.class).and(not(assignableTo(SecureRandom.class))))
            .because("seul SecureRandom est accepté pour l'aléa des clés, nonces, jetons et marques");

    /** Règle 13 — seul common.log (SafeLog) écrit dans les journaux. */
    @ArchTest
    static final ArchRule R13_JOURNAL_PAR_SAFELOG = noClasses().that()
            .resideOutsideOfPackage("tn.medimagetrust.common.log..")
            .should().dependOnClassesThat(new DescribedPredicate<JavaClass>(
                    "sont System.Logger, java.util.logging ou org.jboss.logging") {
                @Override
                public boolean test(JavaClass c) {
                    String name = c.getName();
                    return name.equals("java.lang.System$Logger") || name.startsWith("java.lang.System$Logger$")
                            || name.equals("java.lang.System$LoggerFinder")
                            || c.getPackageName().equals("java.util.logging")
                            || c.getPackageName().startsWith("org.jboss.logging");
                }
            })
            .orShould().callMethod(System.class, "getLogger", String.class)
            .because("toute écriture de journal passe par SafeLog (anti-injection CRLF, secrets masqués, SEC07)");

    /**
     * Règle 14 — tout accès aux données passe par un dépôt Jakarta Data : ni {@code DriverManager}, ni
     * {@code Connection} ({@code prepareStatement}), ni {@code Statement}, ni {@code DataSource} dans le code de
     * production, outil CLI de création de compte compris. Ce que JDQL ne sait pas exprimer (verrou de la chaîne
     * d'audit) passe par la session du dépôt. Aucune exception.
     */
    @ArchTest
    static final ArchRule R14_DONNEES_PAR_JAKARTA_DATA = noClasses().that().resideInAPackage("tn.medimagetrust..")
            .should().dependOnClassesThat(new DescribedPredicate<JavaClass>("sont java.sql.DriverManager, "
                    + "java.sql.Connection, java.sql.Statement (PreparedStatement, CallableStatement) ou "
                    + "javax.sql.DataSource") {
                @Override
                public boolean test(JavaClass c) {
                    return c.isEquivalentTo(DriverManager.class) || c.isAssignableTo(Connection.class)
                            || c.isAssignableTo(Statement.class) || c.isAssignableTo(DataSource.class);
                }
            })
            .because("tout accès aux données passe par un dépôt Jakarta Data : requêtes paramétrées, échec fermé, "
                    + "aucune connexion JDBC ouverte à la main");

    /**
     * Règle 15 — iam est sans état : aucune classe n'appelle {@code getSession} ni {@code changeSessionId} d'une
     * requête servlet, ni ne dépend de {@code HttpSession}. Seule exception : {@link NoHttpSessionFilter}, qui
     * redéfinit ces méthodes pour les rendre impossibles. Prouvée par {@code IamArchitectureRuleSelfTest}.
     */
    @ArchTest
    static final ArchRule R15_SANS_SESSION_HTTP = noClasses().that(new DescribedPredicate<JavaClass>(
                    "sont du projet, hors de NoHttpSessionFilter") {
                @Override
                public boolean test(JavaClass c) {
                    return c.getPackageName().startsWith("tn.medimagetrust")
                            && !c.getName().startsWith(NoHttpSessionFilter.class.getName());
                }
            })
            .should().dependOnClassesThat().areAssignableTo(HttpSession.class)
            .orShould().callMethodWhere(new DescribedPredicate<JavaMethodCall>(
                    "getSession ou changeSessionId d'une requête servlet") {
                @Override
                public boolean test(JavaMethodCall call) {
                    String name = call.getTarget().getName();
                    return (name.equals("getSession") || name.equals("changeSessionId"))
                            && call.getTargetOwner().isAssignableTo(ServletRequest.class);
                }
            })
            .because("iam est sans état : tout l'état d'une connexion est dans les jetons chiffrés et dans la base, "
                    + "jamais dans une session HTTP d'une instance");

    /**
     * Règle 16 — le constructeur d'{@code AccessTokenVerifier} sans tenant ({@code Predicate<String>} : liste de
     * révocation lue sans le {@code tid} du jeton) est réservé aux tests : il ne
     * verrait pas une révocation propre à un établissement.
     * Le code de production, core compris, construit un vérificateur par {@code AccessTokenVerifier.ofTenants} :
     * la liste de révocation est lue dans le tenant du jeton. Prouvée par {@code IamArchitectureRuleSelfTest}.
     */
    @ArchTest
    static final ArchRule R16_VERIFICATEUR_PAR_TENANT = noClasses().that().resideInAPackage("tn.medimagetrust..")
            .should().callConstructor(AccessTokenVerifier.class, String.class, String.class, Function.class,
                    Predicate.class, Clock.class)
            .because("une révocation est propre à son tenant : le code de production lit la liste de révocation "
                    + "dans le tenant du jeton (AccessTokenVerifier.ofTenants), jamais sans tenant");

    /**
     * Règle 17 — aucune classe {@code InMemory…} en production : clés, journal, alertes et compteurs en mémoire sont
     * perdus à chaque arrêt. Ces doublures restent dans les sources de test. Prouvée par {@code IamArchitectureRuleSelfTest}.
     */
    @ArchTest
    static final ArchRule R17_PAS_DE_DOUBLURE_EN_MEMOIRE = noClasses().that().resideInAPackage("tn.medimagetrust..")
            .should().haveSimpleNameStartingWith("InMemory")
            .because("une doublure en mémoire perd ses données à chaque arrêt : elle ne sert qu'aux tests");
}
