package tn.medimagetrust.iam.store;

import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Compte pseudonyme (table {@code account}) : aucun nom ni adresse. {@code id} est le {@code sub} des jetons.
 *
 * @param tenant         tenant (établissement) du compte : le {@code tid} de ses jetons ; jamais la plateforme
 * @param id             identifiant pseudonyme
 * @param login          identifiant de connexion opaque
 * @param passwordPhc    Argon2id au format PHC, ou null (compte à activer : aucune connexion possible)
 * @param totpSecretEnc  secret TOTP chiffré (48 octets), ou null
 * @param totpConfirmed  vrai si le premier code a été vérifié
 * @param totpPendingEnc secret en cours d'enrôlement (chiffré), ou null
 * @param totpLastStep   dernier pas TOTP accepté (anti-rejeu)
 * @param roles          rôles
 * @param etab           établissement
 * @param throttle       compteurs de ralentissement
 * @param disabled       vrai si un administrateur a désactivé le compte : plus aucune connexion ni jeton
 * @param sessionsFrom   une session authentifiée avant cet instant n'est plus prolongée, ou null (aucune limite)
 * @param rolesVersion   version des rôles (1 à la création, +1 à chaque changement, écrite par la base seulement) : portée
 *                       par les jetons d'accès, un jeton d'une autre version est refusé
 */
public record Account(UUID tenant, UUID id, String login, String passwordPhc, byte[] totpSecretEnc,
                      boolean totpConfirmed, byte[] totpPendingEnc, long totpLastStep, List<String> roles, String etab,
                      ThrottlePolicy.State throttle, boolean disabled, Instant sessionsFrom, int rolesVersion) {

    /** Compte actif (non désactivé), sans limite de session, première version de ses rôles. */
    public Account(UUID tenant, UUID id, String login, String passwordPhc, byte[] totpSecretEnc, boolean totpConfirmed,
                   byte[] totpPendingEnc, long totpLastStep, List<String> roles, String etab,
                   ThrottlePolicy.State throttle) {
        this(tenant, id, login, passwordPhc, totpSecretEnc, totpConfirmed, totpPendingEnc, totpLastStep, roles, etab,
                throttle, false, null, 1);
    }

    public Account {
        Objects.requireNonNull(tenant, "tenant");
        if (TenantIds.PLATFORM.equals(tenant)) {
            throw new IllegalArgumentException("Aucun compte dans le tenant plateforme");
        }
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(login, "login");
        roles = List.copyOf(roles);
        Objects.requireNonNull(etab, "etab");
        Objects.requireNonNull(throttle, "throttle");
        totpSecretEnc = totpSecretEnc == null ? null : totpSecretEnc.clone();
        totpPendingEnc = totpPendingEnc == null ? null : totpPendingEnc.clone();
    }

    /** Vrai si le compte a un mot de passe et un second facteur ; faux : il attend un code d'activation. */
    public boolean activated() {
        return passwordPhc != null && totpSecretEnc != null;
    }

    /**
     * Vrai si une session authentifiée à {@code authTime} peut continuer : compte activé, non désactivé, et session
     * ouverte après la dernière fermeture.
     */
    public boolean allowsSession(Instant authTime) {
        return !disabled && activated() && authTime != null
                && (sessionsFrom == null || !authTime.isBefore(sessionsFrom));
    }

    @Override
    public byte[] totpSecretEnc() {
        return totpSecretEnc == null ? null : totpSecretEnc.clone();
    }

    @Override
    public byte[] totpPendingEnc() {
        return totpPendingEnc == null ? null : totpPendingEnc.clone();
    }

    /** Ni condensat ni secret dans les journaux. */
    @Override
    public String toString() {
        return "Account[" + tenant + "/" + id + ", " + roles + ", " + etab + (disabled ? ", désactivé" : "") + "]";
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Account a && tenant.equals(a.tenant) && id.equals(a.id) && login.equals(a.login)
                && Objects.equals(passwordPhc, a.passwordPhc) && Arrays.equals(totpSecretEnc, a.totpSecretEnc)
                && totpConfirmed == a.totpConfirmed && Arrays.equals(totpPendingEnc, a.totpPendingEnc)
                && totpLastStep == a.totpLastStep && roles.equals(a.roles) && etab.equals(a.etab)
                && throttle.equals(a.throttle) && disabled == a.disabled
                && Objects.equals(sessionsFrom, a.sessionsFrom) && rolesVersion == a.rolesVersion;
    }

    @Override
    public int hashCode() {
        return id.hashCode();
    }
}
