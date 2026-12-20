package tn.medimagetrust.iam.store;

import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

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
 * @param passwordPhc    Argon2id au format PHC
 * @param totpSecretEnc  secret TOTP chiffré (48 octets), ou null
 * @param totpConfirmed  vrai si le premier code a été vérifié
 * @param totpPendingEnc secret en cours d'enrôlement (chiffré), ou null
 * @param totpLastStep   dernier pas TOTP accepté (anti-rejeu)
 * @param roles          rôles
 * @param etab           établissement
 * @param throttle       compteurs de ralentissement
 * @param disabled       vrai si un administrateur a désactivé le compte : plus aucune connexion ni jeton
 */
public record Account(UUID tenant, UUID id, String login, String passwordPhc, byte[] totpSecretEnc,
                      boolean totpConfirmed, byte[] totpPendingEnc, long totpLastStep, List<String> roles, String etab,
                      ThrottlePolicy.State throttle, boolean disabled) {

    /** Compte actif (non désactivé). */
    public Account(UUID tenant, UUID id, String login, String passwordPhc, byte[] totpSecretEnc, boolean totpConfirmed,
                   byte[] totpPendingEnc, long totpLastStep, List<String> roles, String etab,
                   ThrottlePolicy.State throttle) {
        this(tenant, id, login, passwordPhc, totpSecretEnc, totpConfirmed, totpPendingEnc, totpLastStep, roles, etab,
                throttle, false);
    }

    public Account {
        Objects.requireNonNull(tenant, "tenant");
        if (TenantIds.PLATFORM.equals(tenant)) {
            throw new IllegalArgumentException("Aucun compte dans le tenant plateforme");
        }
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(login, "login");
        Objects.requireNonNull(passwordPhc, "passwordPhc");
        roles = List.copyOf(roles);
        Objects.requireNonNull(etab, "etab");
        Objects.requireNonNull(throttle, "throttle");
        totpSecretEnc = totpSecretEnc == null ? null : totpSecretEnc.clone();
        totpPendingEnc = totpPendingEnc == null ? null : totpPendingEnc.clone();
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
                && passwordPhc.equals(a.passwordPhc) && Arrays.equals(totpSecretEnc, a.totpSecretEnc)
                && totpConfirmed == a.totpConfirmed && Arrays.equals(totpPendingEnc, a.totpPendingEnc)
                && totpLastStep == a.totpLastStep && roles.equals(a.roles) && etab.equals(a.etab)
                && throttle.equals(a.throttle);
    }

    @Override
    public int hashCode() {
        return id.hashCode();
    }
}
