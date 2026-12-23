package tn.medimagetrust.common.token;

import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import tn.medimagetrust.common.tenant.TenantIds;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Revendications d'un jeton d'accès, lues dans le message JSON du jeton PASETO.
 *
 * <p>Les dates suivent la convention PASETO (revendications enregistrées) : chaîne ISO 8601 avec fuseau, par
 * exemple {@code "2026-11-30T10:00:00Z"}. {@code aud} est une chaîne ou un tableau de chaînes.</p>
 *
 * <p>{@code sub} est un <b>identifiant pseudonyme</b> opaque ({@code [A-Za-z0-9._:-]}, 64 caractères au plus) :
 * un nom ou une adresse électronique (caractère {@code @}, espace) est refusé à la lecture comme à la création.</p>
 *
 * @param iss      émetteur
 * @param sub      identifiant pseudonyme du compte
 * @param tid      tenant (établissement) du compte : identifiant canonique ({@code TenantIds}), <b>obligatoire</b> ;
 *                 seule source du tenant courant côté api
 * @param aud      audiences
 * @param iat      émission
 * @param nbf      début de validité (null : dès l'émission)
 * @param exp      expiration
 * @param jti      identifiant unique du jeton (révocation)
 * @param roles    rôles
 * @param authTime instant de la dernière authentification forte (null si absent)
 * @param amr      méthodes d'authentification ({@code pwd}, {@code otp}…)
 * @param fph      condensat de l'empreinte anti-vol (SHA-256 en base64url du cookie {@code __Secure-Fgp})
 * @param etab     établissement (attribut ABAC ; null si absent)
 * @param fam      famille de jetons d'iam (connexion) à laquelle appartient le jeton : un jeton dont la famille est
 *                 inscrite dans la liste de révocation est refusé ({@link AccessTokenVerifier}) ; null si absent
 * @param rolesVersion version des rôles du compte au moment de l'émission ({@code roles_version}) : rôles changés depuis,
 *                 jeton refusé ; null si absente (jeton émis avant cette revendication : refusé par la liste de production)
 */
public record AccessTokenClaims(
        String iss,
        String sub,
        String tid,
        List<String> aud,
        Instant iat,
        Instant nbf,
        Instant exp,
        String jti,
        List<String> roles,
        Instant authTime,
        List<String> amr,
        String fph,
        String etab,
        String fam,
        Integer rolesVersion) {

    /** Taille maximale d'un message de jeton lu. */
    static final int MAX_BYTES = 4096;

    private static final Pattern PSEUDONYM = Pattern.compile("[A-Za-z0-9._:-]{1,64}");

    /** Identifiant de famille : même forme qu'un {@code jti} de la liste de révocation. */
    private static final Pattern FAMILY = Pattern.compile("[A-Za-z0-9_-]{16,64}");

    public AccessTokenClaims {
        if (sub == null || !PSEUDONYM.matcher(sub).matches()) {
            throw new IllegalArgumentException("sub doit être un identifiant pseudonyme");
        }
        if (!TenantIds.isTenant(tid)) {
            throw new IllegalArgumentException("tid absent ou invalide");
        }
        if (fam != null && !FAMILY.matcher(fam).matches()) {
            throw new IllegalArgumentException("fam invalide");
        }
        if (rolesVersion != null && rolesVersion < 1) {
            throw new IllegalArgumentException("roles_version invalide");
        }
        aud = aud == null ? List.of() : List.copyOf(aud);
        roles = roles == null ? List.of() : List.copyOf(roles);
        amr = amr == null ? List.of() : List.copyOf(amr);
    }

    /**
     * Revendications sans famille ni version des rôles : jeton d'accès signé hors d'une connexion d'iam (tests,
     * outils). Le {@code tid} reste exigé.
     */
    public AccessTokenClaims(String iss, String sub, String tid, List<String> aud, Instant iat, Instant nbf,
                             Instant exp, String jti, List<String> roles, Instant authTime, List<String> amr,
                             String fph, String etab) {
        this(iss, sub, tid, aud, iat, nbf, exp, jti, roles, authTime, amr, fph, etab, null, null);
    }

    /**
     * Lit les revendications d'un message JSON.
     *
     * @throws IllegalArgumentException JSON invalide, type inattendu, date mal formée, {@code sub} non pseudonyme,
     *                                  {@code tid} absent ou mal formé
     */
    public static AccessTokenClaims parse(byte[] message) {
        JsonObject o = StrictJson.object(message, MAX_BYTES);
        return new AccessTokenClaims(
                StrictJson.string(o, "iss"),
                StrictJson.string(o, "sub"),
                StrictJson.string(o, "tid"),
                audiences(o.get("aud")),
                instant(StrictJson.string(o, "iat")),
                optionalInstant(StrictJson.optionalString(o, "nbf")),
                instant(StrictJson.string(o, "exp")),
                StrictJson.string(o, "jti"),
                StrictJson.stringList(o, "roles"),
                optionalInstant(StrictJson.optionalString(o, "auth_time")),
                StrictJson.stringList(o, "amr"),
                StrictJson.optionalString(o, "fph"),
                StrictJson.optionalString(o, "etab"),
                StrictJson.optionalString(o, "fam"),
                StrictJson.optionalPositiveInt(o, "roles_version"));
    }

    /** Message JSON compact (émission par iam, tests). Les dates sont tronquées à la seconde. */
    public byte[] toJson() {
        JsonObjectBuilder b = Json.createObjectBuilder()
                .add("iss", iss)
                .add("sub", sub)
                .add("tid", tid)
                .add("aud", array(aud))
                .add("iat", format(iat))
                .add("exp", format(exp))
                .add("jti", jti)
                .add("roles", array(roles))
                .add("amr", array(amr));
        if (nbf != null) {
            b.add("nbf", format(nbf));
        }
        if (authTime != null) {
            b.add("auth_time", format(authTime));
        }
        if (fph != null) {
            b.add("fph", fph);
        }
        if (etab != null) {
            b.add("etab", etab);
        }
        if (fam != null) {
            b.add("fam", fam);
        }
        if (rolesVersion != null) {
            b.add("roles_version", rolesVersion);
        }
        return b.build().toString().getBytes(StandardCharsets.UTF_8);
    }

    private static List<String> audiences(JsonValue v) {
        if (v instanceof JsonString s) {
            return List.of(s.getString());
        }
        if (v != null && v.getValueType() == JsonValue.ValueType.ARRAY) {
            return StrictJson.stringList(Json.createObjectBuilder().add("aud", v).build(), "aud");
        }
        throw new IllegalArgumentException("aud invalide");
    }

    private static Instant instant(String text) {
        try {
            return OffsetDateTime.parse(text, DateTimeFormatter.ISO_OFFSET_DATE_TIME).toInstant();
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Date invalide");
        }
    }

    private static Instant optionalInstant(String text) {
        return text == null ? null : instant(text);
    }

    private static String format(Instant instant) {
        return instant.truncatedTo(ChronoUnit.SECONDS).toString();
    }

    private static JsonArrayBuilder array(List<String> values) {
        JsonArrayBuilder b = Json.createArrayBuilder();
        values.forEach(b::add);
        return b;
    }
}
