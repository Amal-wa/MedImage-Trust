package tn.medimagetrust.api.data;

import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import tn.medimagetrust.common.limit.ImportQuota;

/**
 * Données de référence du tenant de la session : politique, annuaire, protocoles, habilitations, relations d'échange.
 * Lues par api ; écrites par l'outil en ligne de commande. Seule la politique change aussi depuis api, par
 * {@code tenant_policy_set} : la base refuse toute écriture directe au compte d'api.
 */
@Repository(dataStore = ApiPersistence.UNIT)
public interface DirectoryRepository {

    StatelessSession session();

    @Find
    Optional<TenantPolicyRow> policy(UUID tenantId);

    @Query("from Recipient where flow = :flow and active = true order by label, id")
    List<RecipientRow> activeRecipients(String flow);

    @Find
    Optional<RecipientRow> recipient(UUID id);

    @Insert
    void insert(RecipientRow recipient);

    @Query("update Recipient set active = :active where id = :id")
    int setRecipientActive(UUID id, boolean active);

    @Query("from Protocol where active = true order by label, id")
    List<ProtocolRow> activeProtocols();

    @Find
    Optional<ProtocolRow> protocol(UUID id);

    @Insert
    void insert(ProtocolRow protocol);

    @Query("update Protocol set active = :active where id = :id")
    int setProtocolActive(UUID id, boolean active);

    /** Nombre d'habilitations actives : 1 si le compte est habilité, 0 sinon. */
    @Query("select count(this) from Capability where subject = :subject and capability = :capability and active = true")
    long capabilities(UUID subject, String capability);

    @Query("from TenantExchange order by recipientTenantId, flow")
    List<TenantExchangeRow> exchanges();

    /** Vrai si l'établissement existe et est actif (outil d'administration). */
    default boolean tenantActive(UUID tenant) {
        return session().createNativeQuery("SELECT status FROM tenant WHERE id = :tenant", String.class)
                .setParameter("tenant", tenant).uniqueResultOptional().filter("active"::equals).isPresent();
    }

    /** Compte de cet identifiant dans l'établissement de la session (outil d'administration). */
    default Optional<UUID> account(String login) {
        return session().createNativeQuery("SELECT id FROM account WHERE login = :login", UUID.class)
                .setParameter("login", login).uniqueResultOptional();
    }

    default void savePolicy(UUID tenant, boolean degradedAllowed) {
        session().createNativeMutationQuery("INSERT INTO tenant_policy (tenant_id, degraded_emission_allowed) "
                        + "VALUES (:tenant, :allowed) ON CONFLICT (tenant_id) DO UPDATE "
                        + "SET degraded_emission_allowed = excluded.degraded_emission_allowed, updated_at = now()")
                .setParameter("tenant", tenant).setParameter("allowed", degradedAllowed).executeUpdate();
    }

    default void saveSecondPerson(UUID tenant, boolean required) {
        session().createNativeMutationQuery("INSERT INTO tenant_policy (tenant_id, degraded_emission_allowed, "
                        + "second_person_required) VALUES (:tenant, false, :required) ON CONFLICT (tenant_id) DO UPDATE "
                        + "SET second_person_required = excluded.second_person_required, updated_at = now()")
                .setParameter("tenant", tenant).setParameter("required", required).executeUpdate();
    }

    default void saveBurnedIn(UUID tenant, boolean allowed) {
        session().createNativeMutationQuery("INSERT INTO tenant_policy (tenant_id, degraded_emission_allowed, "
                        + "burned_in_emission_allowed) VALUES (:tenant, false, :allowed) ON CONFLICT (tenant_id) DO UPDATE "
                        + "SET burned_in_emission_allowed = excluded.burned_in_emission_allowed, updated_at = now()")
                .setParameter("tenant", tenant).setParameter("allowed", allowed).executeUpdate();
    }

    default void saveRejectUnmarked(UUID tenant, boolean rejected) {
        session().createNativeMutationQuery("INSERT INTO tenant_policy (tenant_id, degraded_emission_allowed, "
                        + "reject_unmarked_copies) VALUES (:tenant, false, :rejected) ON CONFLICT (tenant_id) DO UPDATE "
                        + "SET reject_unmarked_copies = excluded.reject_unmarked_copies, updated_at = now()")
                .setParameter("tenant", tenant).setParameter("rejected", rejected).executeUpdate();
    }

    /** Change un réglage pour api, avec son événement d'audit et l'alerte A5 ; faux si la valeur était déjà celle-là. */
    default boolean setPolicy(String column, boolean value, String actor, String corr) {
        return session().createNativeQuery("SELECT tenant_policy_set(:column, :value, :actor, :corr)", Boolean.class)
                .setParameter("column", column).setParameter("value", value)
                .setParameter("actor", actor).setParameter("corr", corr).getSingleResult();
    }

    /** Change un quota d'import pour api, avec son événement d'audit et l'alerte A5 ; faux si la valeur était déjà celle-là. */
    default boolean setQuota(ImportQuota quota, int value, String actor, String corr) {
        return session().createNativeQuery("SELECT tenant_quota_set(:column, :value, :standard, :actor, :corr)", Boolean.class)
                .setParameter("column", quota.column()).setParameter("value", value)
                .setParameter("standard", quota.standard()).setParameter("actor", actor).setParameter("corr", corr)
                .getSingleResult();
    }

    default void saveCapability(UUID tenant, UUID subject, String capability, boolean active) {
        session().createNativeMutationQuery("INSERT INTO capability (tenant_id, subject, capability, active) "
                        + "VALUES (:tenant, :subject, :capability, :active) "
                        + "ON CONFLICT (tenant_id, subject, capability) DO UPDATE "
                        + "SET active = excluded.active, updated_at = now()")
                .setParameter("tenant", tenant).setParameter("subject", subject)
                .setParameter("capability", capability).setParameter("active", active).executeUpdate();
    }

    default void saveExchange(UUID tenant, UUID recipientTenant, String flow, boolean active) {
        session().createNativeMutationQuery("INSERT INTO tenant_exchange (tenant_id, recipient_tenant_id, flow, "
                        + "active) VALUES (:tenant, :recipient, :flow, :active) "
                        + "ON CONFLICT (tenant_id, recipient_tenant_id, flow) DO UPDATE "
                        + "SET active = excluded.active, updated_at = now()")
                .setParameter("tenant", tenant).setParameter("recipient", recipientTenant)
                .setParameter("flow", flow).setParameter("active", active).executeUpdate();
    }
}
