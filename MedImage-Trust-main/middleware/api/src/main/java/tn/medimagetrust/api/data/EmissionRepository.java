package tn.medimagetrust.api.data;

import jakarta.data.Limit;
import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Registre des copies émises (ajout seul) et des copies reçues (lecture seule) du tenant de la session. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface EmissionRepository {

    StatelessSession session();

    @Insert
    void insert(EmissionRow emission);

    /** Copie émise par ce compte ; vide pour un autre émetteur, même du même établissement. */
    @Query("from Emission where id = :id and requestedBy = :subject")
    Optional<EmissionRow> emission(UUID id, UUID subject);

    /** Copies marquées d'une image : le registre lu par l'analyse d'une fuite. */
    @Query("from Emission where imageId = :image and degraded = false order by issuedAt, id")
    List<EmissionRow> markedCopies(UUID image);

    /** Vrai si l'émission est au registre. */
    @Query("select count(this) from Emission where id = :id")
    long recorded(UUID id);

    /** Autres destinataires d'une copie marquée de cette image. */
    @Query("select count(distinct recipientId) from Emission "
            + "where imageId = :image and degraded = false and recipientId <> :recipient")
    long otherRecipients(UUID image, UUID recipient);

    /**
     * Destinataire vers lequel un dépôt est permis.
     *
     * @param kid KEK active de son établissement ; {@code null} s'il n'en a pas
     */
    record Target(UUID recipientId, Integer kid) {
    }

    /** Destinataires joignables de l'annuaire pour ce flux ({@code deposit_targets}). */
    default List<Target> targets(String flow) {
        return session().createNativeQuery("SELECT recipient_id, kid FROM deposit_targets(:flow)", Target.class)
                .setParameter("flow", flow).addScalar("recipient_id", UUID.class).addScalar("kid", Integer.class)
                .getResultList();
    }

    /**
     * Dépose la copie chez son destinataire ({@code deposit_reception}) : seul chemin d'écriture vers un autre tenant.
     * À appeler avant tout événement d'audit de la même transaction (ordre des verrous des deux chaînes).
     *
     * @param file fichier du destinataire, distinct de celui de l'émetteur
     * @param kid  KEK active de l'établissement destinataire ; la base refuse toute autre valeur
     */
    default void deposit(UUID emission, String correlationId, UUID file, int kid) {
        session().createNativeQuery("SELECT 1 FROM (SELECT deposit_reception(:emission, :corr, :file, :kid)) AS depot",
                        Integer.class)
                .setParameter("emission", emission).setParameter("corr", correlationId)
                .setParameter("file", file).setParameter("kid", kid).getSingleResult();
    }

    /**
     * Après un dépôt refusé par la politique du destinataire (état SQL {@value #REFUSED_BY_RECIPIENT}) : écrit le refus
     * dans les deux chaînes d'audit et clôt le traitement ({@code deposit_refused}). La base revérifie le refus.
     */
    default void refused(UUID job, String correlationId) {
        session().createNativeQuery("SELECT 1 FROM (SELECT deposit_refused(:job, :corr)) AS refus", Integer.class)
                .setParameter("job", job).setParameter("corr", correlationId).getSingleResult();
    }

    /** État SQL d'un dépôt refusé parce que le destinataire n'accepte pas les copies non marquées. */
    String REFUSED_BY_RECIPIENT = "MT001";

    /**
     * Copie au registre, quel que soit son émetteur : paramètres techniques seulement.
     *
     * @param signingKid absent, comme les suivants, d'une copie non marquée
     */
    record Registered(UUID id, Boolean degraded, Instant issuedAt, Integer signingKid, byte[] proofSha256,
                      Short profileVersion, Short effectiveBits, Short bitsStored, Short pixelRepresentation,
                      Boolean signedOutput) {
    }

    /** Copie portant cet identifiant SOP ({@code emission_registry_lookup}), par son condensat exact. */
    default Optional<Registered> registered(byte[] uidSha256) {
        return session().createNativeQuery("SELECT id, degraded, issued_at, signing_kid, proof_sha256, profile_version, "
                        + "effective_bits, bits_stored, pixel_representation, signed_output "
                        + "FROM emission_registry_lookup(:uid)", Registered.class)
                .setParameter("uid", uidSha256).addScalar("id", UUID.class).addScalar("degraded", Boolean.class)
                .addScalar("issued_at", Instant.class).addScalar("signing_kid", Integer.class)
                .addScalar("proof_sha256", byte[].class).addScalar("profile_version", Short.class)
                .addScalar("effective_bits", Short.class).addScalar("bits_stored", Short.class)
                .addScalar("pixel_representation", Short.class).addScalar("signed_output", Boolean.class)
                .uniqueResultOptional();
    }

    /** Émission de l'établissement de la session, quel que soit son demandeur. */
    @Find
    Optional<EmissionRow> issued(UUID id);

    @Query("from Reception where recipientSubject = :subject and receivedAt <= :at "
            + "and (receivedAt < :at or emissionId > :id) order by receivedAt desc, emissionId")
    List<ReceptionRow> receivedAfter(UUID subject, Instant at, UUID id, Limit limit);

    /** Copies reçues par ce compte, de la plus récente à la plus ancienne. */
    default Page<ReceptionRow> received(UUID subject, Page.Position from, int size) {
        return Page.of(receivedAfter(subject, from.at(), from.id(), Limit.of(size + 1)), size,
                row -> new Page.Position(row.receivedAt, row.emissionId));
    }

    /** Copie reçue par ce compte ; vide pour un autre destinataire. */
    @Query("from Reception where emissionId = :emission and recipientSubject = :subject")
    Optional<ReceptionRow> reception(UUID emission, UUID subject);
}
