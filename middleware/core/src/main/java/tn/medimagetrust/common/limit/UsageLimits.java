package tn.medimagetrust.common.limit;

import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.Correlation;

import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Limites par compte et quotas d'import, comptés en base sous verrou de ligne (fonctions {@code usage_take} et
 * {@code import_take}, V17) : aucune donnée dans l'instance, un redémarrage ne remet rien à zéro, et deux requêtes simultanées
 * ne passent pas ensemble au-dessus d'une limite.
 *
 * <p>Base injoignable : exception, l'appelant refuse la requête (échec fermé).</p>
 */
public final class UsageLimits {

    private final DataSessions sessions;
    private final Clock clock;

    public UsageLimits(DataSessions sessions, Clock clock) {
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Compte une requête.
     *
     * @param clinicalEmission émission clinique : un refus lève une alerte dès la première fois
     * @return vide si elle est acceptée, sinon l'attente avant un nouvel essai
     */
    public Optional<Duration> take(UUID tenant, UUID subject, RequestFamily family, boolean clinicalEmission) {
        return wait(sessions.inTransaction(tenant, s -> s.createNativeQuery("SELECT usage_take(:subject, :family, :limit, "
                        + "make_interval(secs => :window), :emission, :alertAfter, make_interval(secs => :alertWindow), :cap, "
                        + ":corr, :now)", Integer.class)
                .setParameter("subject", subject).setParameter("family", family.code())
                .setParameter("limit", family.limit()).setParameter("window", (double) UsagePolicy.WINDOW.toSeconds())
                .setParameter("emission", clinicalEmission)
                .setParameter("alertAfter", UsagePolicy.REFUSALS_BEFORE_ALERT)
                .setParameter("alertWindow", (double) UsagePolicy.REFUSALS_WINDOW.toSeconds())
                .setParameter("cap", AlertPolicy.ALERTS_PER_RULE)
                .setParameter("corr", Correlation.current()).setParameter("now", clock.instant()).getSingleResult()));
    }

    /**
     * Réserve un import dans les quotas de la journée, avant la lecture du fichier.
     *
     * @param bytes taille annoncée
     * @return vide s'il est accepté, sinon l'attente jusqu'au lendemain (UTC)
     */
    public Optional<Duration> takeImport(UUID tenant, UUID subject, long bytes) {
        return wait(sessions.inTransaction(tenant, s -> s.createNativeQuery("SELECT import_take(:subject, :bytes, "
                        + ":filesAccount, :filesTenant, :mibAccount, :mibTenant, :alertAfter, "
                        + "make_interval(secs => :alertWindow), :cap, :corr, :now)", Integer.class)
                .setParameter("subject", subject).setParameter("bytes", bytes)
                .setParameter("filesAccount", ImportQuota.FILES_PER_ACCOUNT.standard())
                .setParameter("filesTenant", ImportQuota.FILES_PER_TENANT.standard())
                .setParameter("mibAccount", ImportQuota.MIB_PER_ACCOUNT.standard())
                .setParameter("mibTenant", ImportQuota.MIB_PER_TENANT.standard())
                .setParameter("alertAfter", UsagePolicy.REFUSALS_BEFORE_ALERT)
                .setParameter("alertWindow", (double) UsagePolicy.REFUSALS_WINDOW.toSeconds())
                .setParameter("cap", AlertPolicy.ALERTS_PER_RULE)
                .setParameter("corr", Correlation.current()).setParameter("now", clock.instant()).getSingleResult()));
    }

    private static Optional<Duration> wait(int seconds) {
        return seconds == 0 ? Optional.empty() : Optional.of(Duration.ofSeconds(seconds));
    }
}
