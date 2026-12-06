package tn.medimagetrust.common.data;

import jakarta.persistence.EntityManagerFactory;
import org.hibernate.SessionFactory;
import org.hibernate.StatelessSession;
import org.hibernate.Transaction;

import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Unité de travail des dépôts Jakarta Data : une {@link StatelessSession} neuve par opération, dans sa propre
 * transaction (JTA dans WildFly, locale dans les tests et l'outil CLI), fermée à la fin.
 *
 * <p>Pourquoi pas l'injection CDI des dépôts : l'implémentation générée par {@code hibernate-processor} est un bean
 * {@code @Dependent} qui ouvre <b>une</b> session à sa création et la garde jusqu'à sa destruction. Injectée dans un
 * bean {@code @ApplicationScoped}, cette session serait partagée par tous les fils de requête ; or une
 * {@code StatelessSession} n'est pas sûre entre fils. Ici, chaque appel construit le dépôt généré sur sa propre
 * session ({@code new XRepository_(session)}, constructeur public du code généré).</p>
 *
 * <p><b>Tenant obligatoire.</b> Chaque transaction est ouverte dans un tenant : session Hibernate ouverte avec cet
 * identifiant (discriminant {@code @TenantId} : lignes filtrées et remplies d'après la session), puis, en première
 * instruction de la transaction, {@code set_config('medimage.tenant_id', <tenant>, true)} (local à la transaction)
 * pour la Row-Level Security de PostgreSQL. Sans réglage, la base ne montre aucune ligne : les deux niveaux
 * échouent fermés. Le tenant vient toujours du code (jeton vérifié, tenant choisi à la connexion), jamais d'une
 * valeur brute de la requête.</p>
 *
 * <p>La fabrique est obtenue à chaque usage : une unité absente ou une base injoignable lève une exception à la
 * première requête, jamais au déploiement. Toute exception annule la transaction et remonte à l'appelant, qui refuse
 * l'opération (échec fermé).</p>
 */
public final class DataSessions {

    /** Paramètre PostgreSQL lu par les politiques de Row-Level Security ({@code medimage_current_tenant()}). */
    public static final String TENANT_SETTING = "medimage.tenant_id";

    private final Supplier<EntityManagerFactory> factory;

    public DataSessions(Supplier<EntityManagerFactory> factory) {
        this.factory = Objects.requireNonNull(factory, "factory");
    }

    /**
     * Exécute {@code work} dans une transaction du tenant {@code tenant} : validée si {@code work} rend la main,
     * annulée sinon.
     *
     * @throws IllegalArgumentException tenant absent (aucune transaction ouverte)
     */
    public <T> T inTransaction(UUID tenant, Function<StatelessSession, T> work) {
        if (tenant == null) {
            throw new IllegalArgumentException("Tenant requis");
        }
        Objects.requireNonNull(work, "work");
        EntityManagerFactory emf = factory.get();
        if (emf == null) {
            throw new IllegalStateException("Unité de persistance absente");
        }
        try (StatelessSession session = emf.unwrap(SessionFactory.class).withStatelessOptions()
                .tenantIdentifier(tenant).openStatelessSession()) {
            Transaction tx = session.beginTransaction();
            try {
                setTenant(session, tenant);
                T result = work.apply(session);
                tx.commit();
                return result;
            } catch (RuntimeException e) {
                rollbackQuietly(tx, e);
                throw e;
            }
        }
    }

    /** Tenant de la Row-Level Security, local à la transaction ({@code is_local = true}). */
    private static void setTenant(StatelessSession session, UUID tenant) {
        String set = session.createNativeQuery("SELECT set_config('" + TENANT_SETTING + "', :tenant, true)",
                        String.class)
                .setParameter("tenant", tenant.toString())
                .getSingleResult();
        if (!tenant.toString().equals(set)) {
            throw new IllegalStateException("Tenant de session non réglé");
        }
    }

    private static void rollbackQuietly(Transaction tx, RuntimeException cause) {
        try {
            if (tx.isActive()) {
                tx.rollback();
            }
        } catch (RuntimeException r) {
            cause.addSuppressed(r);
        }
    }
}
