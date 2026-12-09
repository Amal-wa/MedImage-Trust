package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code decision_roni} ({@code api/db/migration/V6__api_metier.sql}). Décision sur la RONI proposée
 * d'une image (ajout seul) : la plus récente fait foi.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "DecisionRoni")
@Table(name = "decision_roni")
public class DecisionRoniEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "image_id", nullable = false)
    UUID imageId;

    @Column(name = "decision", nullable = false)
    String decision;

    @Column(name = "motif")
    String motif;

    @Column(name = "validateur", nullable = false)
    UUID validateur;

    @Column(name = "decidee_le", insertable = false, updatable = false)
    Instant decideeLe;

    @Column(name = "profil_version", nullable = false)
    short profilVersion;

    @Column(name = "mask_digest", nullable = false)
    byte[] maskDigest;

    /** Pour Jakarta Persistence. */
    protected DecisionRoniEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public DecisionRoniEntity(UUID id, UUID imageId, String decision, String motif, UUID validateur,
                              short profilVersion, byte[] maskDigest) {
        this.id = id;
        this.imageId = imageId;
        this.decision = decision;
        this.motif = motif;
        this.validateur = validateur;
        this.profilVersion = profilVersion;
        this.maskDigest = maskDigest;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code id}. */
    public UUID id() {
        return id;
    }

    /** Colonne {@code image_id}. */
    public UUID imageId() {
        return imageId;
    }

    /** Colonne {@code decision}. */
    public String decision() {
        return decision;
    }

    /** Colonne {@code motif}. */
    public String motif() {
        return motif;
    }

    /** Colonne {@code validateur}. */
    public UUID validateur() {
        return validateur;
    }

    /** Colonne {@code decidee_le}. */
    public Instant decideeLe() {
        return decideeLe;
    }

    /** Colonne {@code profil_version}. */
    public short profilVersion() {
        return profilVersion;
    }

    /** Colonne {@code mask_digest}. */
    public byte[] maskDigest() {
        return maskDigest == null ? null : maskDigest.clone();
    }
}
