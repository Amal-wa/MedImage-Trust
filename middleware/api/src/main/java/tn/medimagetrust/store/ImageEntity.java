package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code image} ({@code api/db/migration/V6__api_metier.sql}). Original importé : condensat,
 * modalité, dimensions, profil de pixels, RONI proposée. Aucun attribut DICOM en clair ; le fichier chiffré porte le
 * nom {@link #id}.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "Image")
@Table(name = "image")
public class ImageEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "sha256", nullable = false)
    byte[] sha256;

    @Column(name = "modalite", nullable = false)
    String modalite;

    @Column(name = "lignes", nullable = false)
    int lignes;

    @Column(name = "colonnes", nullable = false)
    int colonnes;

    @Column(name = "bits_stored", nullable = false)
    short bitsStored;

    @Column(name = "pixel_representation", nullable = false)
    short pixelRepresentation;

    @Column(name = "b_eff")
    Short bEff;

    @Column(name = "etat", nullable = false)
    String etat;

    @Column(name = "motif_non_marquable")
    String motifNonMarquable;

    @Column(name = "roni_blocs")
    Integer roniBlocs;

    @Column(name = "profil_version")
    Short profilVersion;

    @Column(name = "mask_digest")
    byte[] maskDigest;

    @Column(name = "kid_stockage", nullable = false)
    int kidStockage;

    @Column(name = "auteur", nullable = false)
    UUID auteur;

    @Column(name = "importee_le", insertable = false, updatable = false)
    Instant importeeLe;

    /** Pour Jakarta Persistence. */
    protected ImageEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public ImageEntity(UUID id, byte[] sha256, String modalite, int lignes, int colonnes, short bitsStored,
                       short pixelRepresentation, Short bEff, String etat, String motifNonMarquable, Integer roniBlocs,
                       Short profilVersion, byte[] maskDigest, int kidStockage, UUID auteur) {
        this.id = id;
        this.sha256 = sha256;
        this.modalite = modalite;
        this.lignes = lignes;
        this.colonnes = colonnes;
        this.bitsStored = bitsStored;
        this.pixelRepresentation = pixelRepresentation;
        this.bEff = bEff;
        this.etat = etat;
        this.motifNonMarquable = motifNonMarquable;
        this.roniBlocs = roniBlocs;
        this.profilVersion = profilVersion;
        this.maskDigest = maskDigest;
        this.kidStockage = kidStockage;
        this.auteur = auteur;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code id}. */
    public UUID id() {
        return id;
    }

    /** Colonne {@code sha256}. */
    public byte[] sha256() {
        return sha256 == null ? null : sha256.clone();
    }

    /** Colonne {@code modalite}. */
    public String modalite() {
        return modalite;
    }

    /** Colonne {@code lignes}. */
    public int lignes() {
        return lignes;
    }

    /** Colonne {@code colonnes}. */
    public int colonnes() {
        return colonnes;
    }

    /** Colonne {@code bits_stored}. */
    public short bitsStored() {
        return bitsStored;
    }

    /** Colonne {@code pixel_representation}. */
    public short pixelRepresentation() {
        return pixelRepresentation;
    }

    /** Colonne {@code b_eff}. */
    public Short bEff() {
        return bEff;
    }

    /** Colonne {@code etat}. */
    public String etat() {
        return etat;
    }

    /** Colonne {@code motif_non_marquable}. */
    public String motifNonMarquable() {
        return motifNonMarquable;
    }

    /** Colonne {@code roni_blocs}. */
    public Integer roniBlocs() {
        return roniBlocs;
    }

    /** Colonne {@code profil_version}. */
    public Short profilVersion() {
        return profilVersion;
    }

    /** Colonne {@code mask_digest}. */
    public byte[] maskDigest() {
        return maskDigest == null ? null : maskDigest.clone();
    }

    /** Colonne {@code kid_stockage}. */
    public int kidStockage() {
        return kidStockage;
    }

    /** Colonne {@code auteur}. */
    public UUID auteur() {
        return auteur;
    }

    /** Colonne {@code importee_le}. */
    public Instant importeeLe() {
        return importeeLe;
    }
}
