package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/** Qualification d'une alerte (BF10, CU10), hors du journal. Ajout seul : la plus récente de l'alerte fait foi. */
@Entity(name = "AlertQualification")
@Table(name = "alerte_qualification")
public class AlertQualificationRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tid", nullable = false, updatable = false)
    public UUID tenantId;

    /** Numéro croissant, tiré par la base. */
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false)
    public Long id;

    /** Numéro, dans le journal, de l'entrée {@code ALERT_RAISED}. */
    @Column(name = "alerte_seq", nullable = false)
    public long alertSeq;

    /** Code de {@link tn.medimagetrust.api.journal.AlertStatus}. */
    @Column(name = "statut", nullable = false)
    public String status;

    /** Texte libre, facultatif : jamais journalisé. */
    @Column(name = "commentaire")
    public String comment;

    @Column(name = "auteur", nullable = false)
    public String author;

    /** Date écrite par la base ; lue après l'ajout par {@link AlertQualificationRepository#add}. */
    @Column(name = "horodatage", nullable = false, insertable = false, updatable = false)
    public Instant qualifiedAt;
}
