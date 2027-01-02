package tn.medimagetrust.common.watch;

import org.hibernate.StatelessSession;
import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.log.Correlation;

import java.time.Instant;

/**
 * Alerte comptée par la base ({@code security_alert}, V16) dans la chaîne du tenant de la session : la première d'un cas
 * s'écrit au journal, les suivantes font avancer son compteur pendant {@link AlertPolicy#ALERT_WINDOW}. Toutes les instances
 * d'api et d'iam comptent ensemble.
 */
public final class SecurityAlerts {

    /** {@code règle:précision} tient dans la ressource du journal (64 caractères). */
    private static final int MAX_RESOURCE = 64;

    private SecurityAlerts() {
    }

    /**
     * Lève l'alerte.
     *
     * @param rule   nom de la règle, de la liste fermée de la base
     * @param subject cas : une alerte par cas et par fenêtre
     * @param detail précision inscrite au journal : codes et identifiants techniques seulement
     * @param count  valeur de départ du compteur
     */
    public static void raise(StatelessSession session, String rule, String subject, String detail, int count, Instant now) {
        session.createNativeQuery("SELECT 1 FROM (SELECT security_alert(:rule, :subject, :detail, :count, "
                        + "make_interval(secs => :window), CAST(NULL AS integer), :corr, :now)) AS alerte", Integer.class)
                .setParameter("rule", rule).setParameter("subject", subject)
                .setParameter("detail", detail.substring(0, Math.min(detail.length(), MAX_RESOURCE - 1 - rule.length())))
                .setParameter("count", count)
                .setParameter("window", (double) AlertPolicy.ALERT_WINDOW.toSeconds())
                .setParameter("corr", Correlation.current()).setParameter("now", now).getSingleResult();
    }
}
