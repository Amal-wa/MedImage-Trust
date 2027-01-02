package tn.medimagetrust.api.data;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceUnit;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.data.LocalPersistence;

import java.util.List;
import java.util.Map;

/**
 * Unité de persistance {@value #UNIT} : données métier et journal d'audit d'api (source {@code MedImageDS}, compte
 * {@code medimage_api}, membre de {@code api_app} et {@code app_role}).
 *
 * <p>Bean CDI dans WildFly ({@link #sessions()}). Hors serveur (outil en ligne de commande, tests) : {@link #open}.
 * {@code ApiPersistenceXmlTest} vérifie que les deux définitions sont les mêmes.</p>
 */
@ApplicationScoped
public class ApiPersistence {

    /** Nom de l'unité. */
    public static final String UNIT = "api";

    /** Entités de l'unité, dans l'ordre du {@code persistence.xml}. */
    public static final List<Class<?>> ENTITIES = List.of(AlertQualificationRow.class, AnalysisAccusationRow.class,
            AnalysisResultRow.class, AuditLogRow.class, CapabilityRow.class, EmissionRow.class, ImageRow.class, KekKeyRow.class, ProcessingJobRow.class,
            ProtocolRow.class, ReceptionRow.class, RecipientRow.class, RoniDecisionRow.class, SigningKeyRow.class, TenantExchangeRow.class,
            TenantIssuerRow.class, TenantPolicyRow.class, VerificationResultRow.class);

    @PersistenceUnit(unitName = UNIT)
    EntityManagerFactory unit;

    /** Transactions de l'unité, chacune dans un tenant. */
    public DataSessions sessions() {
        return new DataSessions(() -> unit);
    }

    /** Unité ouverte hors serveur, sur une connexion JDBC donnée (transactions locales). */
    public static EntityManagerFactory open(String jdbcUrl, String user, String password,
                                            Map<String, String> overrides) {
        return LocalPersistence.open(UNIT, ENTITIES, jdbcUrl, user, password, overrides);
    }
}
