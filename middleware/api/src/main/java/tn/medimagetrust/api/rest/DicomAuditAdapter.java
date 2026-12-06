package tn.medimagetrust.api.rest;

import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.dicom.DicomAuditSink;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Relie les événements de la lecture DICOM ({@link DicomAuditSink}) au journal d'audit commun ({@link AuditSink}),
 * sans modifier le package {@code dicom}. Un événement ne porte qu'un code fixe, jamais la valeur du fichier :
 *
 * <ul>
 *   <li>{@code DICOM_SUSPICIOUS_PREAMBLE} → {@code SUSPICIOUS_FILE}, FAILURE, {@code dicom_suspicious_preamble}
 *       (le fichier est rejeté) ;</li>
 *   <li>{@code DICOM_SUSPICIOUS_TEXT} → {@code SUSPICIOUS_FILE}, SUCCESS, {@code dicom_suspicious_text} (le fichier
 *       est accepté et signalé).</li>
 * </ul>
 *
 * <p><b>Échec fermé.</b> Si aucun journal n'est disponible ou si l'écriture échoue, {@link #record} lève
 * {@link IllegalStateException} : {@code DicomReader} traite toute exception comme un rejet du fichier
 * ({@code MALFORMED}). Un fichier suspect n'est donc jamais accepté sans trace.</p>
 */
public final class DicomAuditAdapter implements DicomAuditSink {

    private final Optional<AuditSink> sink;
    private final UUID tenant;
    private final String actor;
    private final Clock clock;

    /**
     * @param sink   journal commun (vide : tout événement fait rejeter le fichier)
     * @param tenant tenant de l'utilisateur qui importe ({@code tid} de son jeton vérifié) : chaîne d'audit visée
     * @param actor  {@code sub} pseudonyme de l'utilisateur qui importe, ou null (anonymous)
     */
    public DicomAuditAdapter(Optional<AuditSink> sink, UUID tenant, String actor, Clock clock) {
        this.sink = Objects.requireNonNull(sink, "sink");
        this.tenant = Objects.requireNonNull(tenant, "tenant");
        this.actor = actor;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void record(Event event) {
        AuditEvent e = switch (event) {
            case DICOM_SUSPICIOUS_PREAMBLE -> AuditEvent.of(tenant, AuditEventType.SUSPICIOUS_FILE, actor,
                    null, AuditOutcome.FAILURE, "dicom_suspicious_preamble", clock);
            case DICOM_SUSPICIOUS_TEXT -> AuditEvent.of(tenant, AuditEventType.SUSPICIOUS_FILE, actor,
                    null, AuditOutcome.SUCCESS, "dicom_suspicious_text", clock);
        };
        if (!tn.medimagetrust.common.audit.Audit.record(sink, e)) {
            throw new IllegalStateException("Journal d'audit indisponible");
        }
    }
}
