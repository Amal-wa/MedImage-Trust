package tn.medimagetrust.common.data;

import jakarta.persistence.EntityManagerFactory;
import org.hibernate.SessionFactory;
import org.hibernate.StatelessSession;
import org.hibernate.Transaction;

import java.util.Objects;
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
 * <p>La fabrique est obtenue à chaque usage : une unité absente ou une base injoignable lève une exception à la
 * première requête, jamais au déploiement. Toute exception annule la transaction et remonte à l'appelant, qui refuse
 * l'opération (échec fermé).</p>
 */
public final class DataSessions {

    private final Supplier<EntityManagerFactory> factory;

    public DataSessions(Supplier<EntityManagerFactory> factory) {
        this.factory = Objects.requireNonNull(factory, "factory");
    }

    /** Exécute {@code work} dans une transaction : validée si {@code work} rend la main, annulée sinon. */
    public <T> T inTransaction(Function<StatelessSession, T> work) {
        Objects.requireNonNull(work, "work");
        EntityManagerFactory emf = factory.get();
        if (emf == null) {
            throw new IllegalStateException("Unité de persistance absente");
        }
        try (StatelessSession session = emf.unwrap(SessionFactory.class).openStatelessSession()) {
            Transaction tx = session.beginTransaction();
            try {
                T result = work.apply(session);
                tx.commit();
                return result;
            } catch (RuntimeException e) {
                rollbackQuietly(tx, e);
                throw e;
            }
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
