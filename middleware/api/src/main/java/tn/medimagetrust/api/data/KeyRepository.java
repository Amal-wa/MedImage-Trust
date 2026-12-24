package tn.medimagetrust.api.data;

import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Établissement émetteur, numéros de KEK et registre des clés publiques. Aucun octet de clé secrète ici. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface KeyRepository {

    /** Clé publique d'un kid, quel que soit l'établissement ({@code signing_key_lookup}). */
    record PublicKeyRow(int kid, int issuerId, byte[] publicKey, Instant validFrom, Instant validTo,
                        Instant revokedAt) {
    }

    StatelessSession session();

    @Find
    Optional<TenantIssuerRow> issuer(java.util.UUID tenantId);

    @Insert
    void insert(TenantIssuerRow issuer);

    @Query("from KekKey where status = 'active'")
    Optional<KekKeyRow> activeKek();

    @Find
    Optional<KekKeyRow> kek(int kid);

    @Query("from KekKey order by kid")
    List<KekKeyRow> keks();

    @Insert
    void insert(KekKeyRow kek);

    /** Retire le kid actif : il ne sert plus qu'à lire et à vérifier. */
    @Query("update KekKey set status = 'retired', retiredAt = :now where kid = :kid and status = 'active'")
    int retireKek(int kid, Instant now);

    @Query("from SigningKey order by kid, usage")
    List<SigningKeyRow> signingKeys();

    @Insert
    void insert(SigningKeyRow key);

    @Query("update SigningKey set validTo = :end where kid = :kid and validTo is null and revokedAt is null")
    int endValidity(int kid, Instant end);

    /** Résultat de {@code kek_reserve} : {@code ok}, {@code non_declare}, {@code conflit} ou {@code limite}. */
    record Reservation(String outcome, Integer kid) {
    }

    /**
     * Réserve un kid pour api ; l'événement d'audit est écrit avec la réservation.
     *
     * @param replaces kid actif à remplacer ; {@code null} : aucun kid ne doit être actif
     */
    default Reservation reserve(Integer replaces, String actor, String corr) {
        return session().createNativeQuery("SELECT outcome, reserved_kid FROM kek_reserve(cast(:replaces as integer), "
                        + ":actor, :corr)", Reservation.class)
                .setParameter("replaces", replaces, Integer.class).setParameter("actor", actor).setParameter("corr", corr)
                .addScalar("outcome", String.class).addScalar("reserved_kid", Integer.class).getSingleResult();
    }

    /** Active un kid réservé, dont la KEK est déjà dans le magasin ; faux si la situation a changé. */
    default boolean activate(int kid, byte[] signature, byte[] anchor, String actor, String corr) {
        return session().createNativeQuery("SELECT kek_activate(:kid, :signature, :anchor, :actor, :corr)", Boolean.class)
                .setParameter("kid", kid).setParameter("signature", signature).setParameter("anchor", anchor)
                .setParameter("actor", actor).setParameter("corr", corr).getSingleResult();
    }

    /** Révoque un kid : {@code ok}, {@code absente} ou {@code deja_revoquee}. Date posée par la base. */
    default String revoke(int kid, String reason, String actor, String corr) {
        return session().createNativeQuery("SELECT signing_key_revoke(:kid, :reason, :actor, :corr)", String.class)
                .setParameter("kid", kid).setParameter("reason", reason)
                .setParameter("actor", actor).setParameter("corr", corr).getSingleResult();
    }

    /**
     * KEK de la plateforme.
     *
     * @param publicKey  clé d'ancrage de la chaîne de la plateforme
     * @param exportedAt dernier export hors ligne ; {@code null} : jamais exportée
     */
    record PlatformKek(int kid, String status, byte[] publicKey, Instant exportedAt) {
        public boolean active() {
            return "active".equals(status);
        }
    }

    /** Toutes les KEK de la plateforme, actives ou retirées. */
    default List<PlatformKek> platformKeks() {
        return session().createNativeQuery("SELECT kid, status, public_key, exported_at FROM platform_kek ORDER BY kid",
                        PlatformKek.class)
                .addScalar("kid", Integer.class).addScalar("status", String.class).addScalar("public_key", byte[].class)
                .addScalar("exported_at", Instant.class).getResultList();
    }

    /** Remplace la KEK active de la plateforme (outil d'administration, session de la plateforme). */
    default void replacePlatformKek(int kid, byte[] publicKey) {
        session().createNativeMutationQuery("UPDATE platform_kek SET status = 'retired', retired_at = now() "
                + "WHERE status = 'active'").executeUpdate();
        session().createNativeMutationQuery("INSERT INTO platform_kek (kid, public_key) VALUES (:kid, :key)")
                .setParameter("kid", kid).setParameter("key", publicKey).executeUpdate();
    }

    /** Date l'export de ces kid, tous établissements et plateforme ; un seul kid inconnu : tout est refusé. */
    default void exported(Integer[] kids) {
        session().createNativeQuery("SELECT kek_exported(:kids)", Integer.class).setParameter("kids", kids)
                .getSingleResult();
    }

    default int nextIssuerId() {
        return nextValue("tenant_issuer_seq");
    }

    default int nextKid() {
        return nextValue("kek_kid_seq");
    }

    private int nextValue(String sequence) {
        return session().createNativeQuery("SELECT nextval(cast(:sequence as regclass))", Long.class)
                .setParameter("sequence", sequence).getSingleResult().intValue();
    }

    /** Clé de signature de W de ce kid ; vide si le kid n'est pas enregistré. */
    default Optional<PublicKeyRow> lookup(int kid) {
        return session().createNativeQuery("SELECT kid, issuer_id, public_key, valid_from, valid_to, revoked_at "
                        + "FROM signing_key_lookup(:kid)", PublicKeyRow.class)
                .setParameter("kid", kid)
                .addScalar("kid", Integer.class).addScalar("issuer_id", Integer.class)
                .addScalar("public_key", byte[].class).addScalar("valid_from", Instant.class)
                .addScalar("valid_to", Instant.class).addScalar("revoked_at", Instant.class)
                .uniqueResultOptional();
    }
}
