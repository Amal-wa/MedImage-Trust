package tn.medimagetrust.iam.oauth;

import java.util.Locale;

/**
 * Raison précise d'un refus de connexion ou d'émission de jetons. Elle n'est écrite que côté serveur : ligne de
 * journal ({@link RefusalLog}, code en majuscules) et événement d'audit ({@code LOGIN_REFUSED} ou
 * {@code TOKEN_REFUSED}, code en minuscules comme motif). La réponse au client ne la révèle jamais : même
 * {@code Location}, mêmes en-têtes, un seul Argon2id pour toute raison d'un même refus.
 */
public enum RefusalReason {
    // ----------------------------------------------------------------- connexion (/oauth/authorize, /reauth)
    /** Requête OAuth non recevable (client, {@code redirect_uri}, PKCE, {@code state}) ou paramètre en double. */
    BAD_REQUEST,
    /** Adresse IP ralentie (trop d'échecs récents depuis elle). */
    THROTTLED,
    /** Mot de passe hors de 12 à 128 caractères (refusé avant tout calcul). */
    BAD_LENGTH,
    /** Tenant absent, mal formé, inconnu ou plateforme. */
    TENANT_UNKNOWN,
    /** Tenant connu mais suspendu. */
    TENANT_SUSPENDED,
    /** Identifiant inconnu dans le tenant déclaré (ou mal formé). */
    UNKNOWN_LOGIN,
    /** Compte désactivé par un administrateur. */
    ACCOUNT_DISABLED,
    /** Compte en attente forcée après des échecs (ralentissement progressif). */
    LOCKED,
    /** Mot de passe faux. */
    BAD_PASSWORD,
    /** Compte sans second facteur utilisable : secret TOTP absent, ou TOTP non confirmé et aucun code saisi. */
    ACCOUNT_PENDING,
    /** Code TOTP faux. */
    BAD_TOTP,
    /** Code TOTP déjà utilisé (même pas ou pas antérieur). */
    TOTP_REPLAY,
    /** Code de secours sur un compte dont le TOTP n'est pas encore confirmé (première connexion). */
    RECOVERY_ON_PENDING,
    /** Code de secours faux ou déjà utilisé. */
    BAD_RECOVERY,
    // ----------------------------------------------------------------- activation (/activation)
    /** Aucun code d'activation ouvert pour ce compte. */
    NO_ACTIVATION,
    /** Code d'activation échu (24 heures). */
    ACTIVATION_EXPIRED,
    /** Code d'activation faux, mal formé, ou utilisé entre-temps. */
    BAD_ACTIVATION,
    // ----------------------------------------------------------------- jetons (/oauth/token)
    /** {@code grant_type} absent ou non pris en charge, {@code refresh_token} dans le corps. */
    BAD_GRANT_TYPE,
    /** {@code client_id} absent ou inconnu, ou autre client que celui du code ou du jeton. */
    BAD_CLIENT,
    /** {@code Origin} absente ou hors liste (rafraîchissement, révocation). */
    FORBIDDEN_ORIGIN,
    /** Code d'autorisation illisible (falsifié, autre clé, mal formé) ou absent. */
    BAD_CODE,
    /** Code d'autorisation déjà échangé : famille révoquée. */
    CODE_REPLAY,
    /** Code d'autorisation expiré (60 s). */
    CODE_EXPIRED,
    /** {@code redirect_uri} de l'échange différente de celle du code. */
    REDIRECT_MISMATCH,
    /** {@code code_verifier} PKCE faux. */
    BAD_VERIFIER,
    /**
     * Aucun cookie de rafraîchissement (refresh_token = null) : état normal d'un visiteur sans session (la PWA tente un rafraîchissement à
     * chaque ouverture). Ligne de journal au niveau INFO, sans événement d'audit : sinon, n'importe quel client
     * anonyme remplirait la chaîne d'audit de la plateforme.
     */
    NO_REFRESH,
    /** Cookie de rafraîchissement en double ou illisible (non authentique). */
    BAD_REFRESH,
    /** Jeton de rafraîchissement déjà échangé, puis représenté : vol possible, famille révoquée. Jamais pour un jeton refusé. */
    REFRESH_REUSE,
    /** Jeton de rafraîchissement expiré (inactivité ou durée maximale). */
    REFRESH_EXPIRED,
    /** Famille de jetons déjà révoquée (déconnexion, rejeu). */
    FAMILY_REVOKED,
    /** Session ouverte avant une désactivation ou une réinitialisation (second facteur, mot de passe) : elle n'est plus prolongée. */
    SESSION_CLOSED,
    /** Compte du code ou du jeton introuvable. */
    UNKNOWN_ACCOUNT;

    /** Vrai si le refus va aussi dans {@code audit_log} : toutes les raisons sauf {@link #NO_REFRESH}. */
    public boolean audited() {
        return this != NO_REFRESH;
    }

    /** Motif d'audit : le code en minuscules ({@code [a-z0-9_]}, 32 caractères au plus). */
    public String auditReason() {
        return name().toLowerCase(Locale.ROOT);
    }
}
