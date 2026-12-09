package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code alerte} ({@code api/db/migration/V6__api_metier.sql}). Alerte A1 à A7, écrite par le service
 * d'audit (ajout seul).
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "Alerte")
@Table(name = "alerte")
public class AlerteEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "regle", nullable = false)
    String regle;

    @Column(name = "gravite", nullable = false)
    String gravite;

    @Column(name = "acteur")
    String acteur;

    @Column(name = "correlation")
    String correlation;

    @Column(name = "audit_seq")
    Long auditSeq;

    @Column(name = "horodatage", nullable = false)
    Instant horodatage;

    /** Pour Jakarta Persistence. */
    protected AlerteEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public AlerteEntity(UUID id, String regle, String gravite, String acteur, String correlation, Long auditSeq,
                        Instant horodatage) {
        this.id = id;
        this.regle = regle;
        this.gravite = gravite;
        this.acteur = acteur;
        this.correlation = correlation;
        this.auditSeq = auditSeq;
        this.horodatage = horodatage;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code id}. */
    public UUID id() {
        return id;
    }

    /** Colonne {@code regle}. */
    public String regle() {
        return regle;
    }

    /** Colonne {@code gravite}. */
    public String gravite() {
        return gravite;
    }

    /** Colonne {@code acteur}. */
    public String acteur() {
        return acteur;
    }

    /** Colonne {@code correlation}. */
    public String correlation() {
        return correlation;
    }

    /** Colonne {@code audit_seq}. */
    public Long auditSeq() {
        return auditSeq;
    }

    /** Colonne {@code horodatage}. */
    public Instant horodatage() {
        return horodatage;
    }
}
