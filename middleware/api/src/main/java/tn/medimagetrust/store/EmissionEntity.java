package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code emission} ({@code api/db/migration/V6__api_metier.sql}). Entrée du registre des émissions
 * (SEC06). {@code issued_at} est posé par la base (relire l'entité après l'insertion) ; seul l'état change ensuite.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "Emission")
@Table(name = "emission")
public class EmissionEntity {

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

    @Column(name = "destinataire_id", nullable = false)
    UUID destinataireId;

    @Column(name = "flux", nullable = false)
    String flux;

    @Column(name = "etat", nullable = false)
    String etat;

    @Column(name = "motif")
    String motif;

    @Column(name = "kid")
    Integer kid;

    @Column(name = "version_s")
    Short versionS;

    @Column(name = "b_eff")
    Short bEff;

    @Column(name = "mask_digest")
    byte[] maskDigest;

    @Column(name = "sop_instance_uid")
    String sopInstanceUid;

    @Column(name = "sha256_copie")
    byte[] sha256Copie;

    @Column(name = "issued_at", insertable = false, updatable = false)
    Instant issuedAt;

    @Column(name = "degradee", nullable = false)
    boolean degradee;

    @Column(name = "emetteur", nullable = false)
    UUID emetteur;

    @Column(name = "cree_le", insertable = false, updatable = false)
    Instant creeLe;

    /** Pour Jakarta Persistence. */
    protected EmissionEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public EmissionEntity(UUID id, UUID imageId, UUID destinataireId, String flux, String etat, String motif,
                          Integer kid, Short versionS, Short bEff, byte[] maskDigest, String sopInstanceUid,
                          byte[] sha256Copie, boolean degradee, UUID emetteur) {
        this.id = id;
        this.imageId = imageId;
        this.destinataireId = destinataireId;
        this.flux = flux;
        this.etat = etat;
        this.motif = motif;
        this.kid = kid;
        this.versionS = versionS;
        this.bEff = bEff;
        this.maskDigest = maskDigest;
        this.sopInstanceUid = sopInstanceUid;
        this.sha256Copie = sha256Copie;
        this.degradee = degradee;
        this.emetteur = emetteur;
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

    /** Colonne {@code destinataire_id}. */
    public UUID destinataireId() {
        return destinataireId;
    }

    /** Colonne {@code flux}. */
    public String flux() {
        return flux;
    }

    /** Colonne {@code etat}. */
    public String etat() {
        return etat;
    }

    /** Colonne {@code motif}. */
    public String motif() {
        return motif;
    }

    /** Colonne {@code kid}. */
    public Integer kid() {
        return kid;
    }

    /** Colonne {@code version_s}. */
    public Short versionS() {
        return versionS;
    }

    /** Colonne {@code b_eff}. */
    public Short bEff() {
        return bEff;
    }

    /** Colonne {@code mask_digest}. */
    public byte[] maskDigest() {
        return maskDigest == null ? null : maskDigest.clone();
    }

    /** Colonne {@code sop_instance_uid}. */
    public String sopInstanceUid() {
        return sopInstanceUid;
    }

    /** Colonne {@code sha256_copie}. */
    public byte[] sha256Copie() {
        return sha256Copie == null ? null : sha256Copie.clone();
    }

    /** Colonne {@code issued_at}. */
    public Instant issuedAt() {
        return issuedAt;
    }

    /** Colonne {@code degradee}. */
    public boolean degradee() {
        return degradee;
    }

    /** Colonne {@code emetteur}. */
    public UUID emetteur() {
        return emetteur;
    }

    /** Colonne {@code cree_le}. */
    public Instant creeLe() {
        return creeLe;
    }
}
