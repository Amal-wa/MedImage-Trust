package tn.medimagetrust.iam.oauth;

import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.token.InvalidTokenException;
import tn.medimagetrust.common.token.LocalKeyFooter;
import tn.medimagetrust.common.token.Pae;
import tn.medimagetrust.common.token.PasetoV4Local;
import tn.medimagetrust.common.token.StrictJson;
import tn.medimagetrust.iam.keys.LocalKeyProvider;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * {@link GrantTokens} en PASETO {@code v4.local} ({@link PasetoV4Local} : XChaCha20 et BLAKE2b, clé symétrique de
 * 256 bits du magasin Elytron, {@link LocalKeyProvider}). Pied {@code {"kid":"k4.lid.…"}} pour choisir la clé.
 *
 * <ul>
 *   <li><b>Code</b> : revendications {@code typ=code}, {@code tid}, {@code sub}, {@code client_id},
 *       {@code redirect_uri}, {@code code_challenge}, {@code jti}, {@code fam}, {@code auth_time}, {@code amr},
 *       {@code iat}, {@code exp}. Assertion implicite : {@code PAE("medimage-iam/code", client_id, redirect_uri)} ; un
 *       code présenté avec un autre client ou une autre {@code redirect_uri} ne se déchiffre pas.</li>
 *   <li><b>Rafraîchissement</b> : {@code typ=refresh}, {@code tid}, {@code sub}, {@code client_id}, {@code fam},
 *       {@code jti}, {@code auth_time}, {@code amr}, {@code iat}, {@code exp}. Assertion implicite :
 *       {@code PAE("medimage-iam/refresh", client enregistré)} ; le {@code client_id} de la requête est comparé à la
 *       revendication par l'appelant (un autre client révoque la famille).</li>
 * </ul>
 *
 * <p>Le type ({@code typ}) et l'assertion implicite séparent les deux sortes de jeton : un code ne peut pas servir de
 * jeton de rafraîchissement, ni l'inverse.</p>
 */
public final class PasetoGrantTokens implements GrantTokens {

    private static final byte[] CODE_CONTEXT = "medimage-iam/code".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] REFRESH_CONTEXT = "medimage-iam/refresh".getBytes(StandardCharsets.US_ASCII);
    private static final int MAX_MESSAGE_BYTES = 2048;
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_-]{16,64}");
    private static final Pattern CHALLENGE = Pattern.compile("[A-Za-z0-9_-]{43}");

    private final LocalKeyProvider keys;
    private final String registeredClient;
    private final Clock clock;
    private final SecureRandom random;

    /**
     * @param keys             clés symétriques
     * @param registeredClient client enregistré (assertion implicite des jetons de rafraîchissement)
     * @param clock            horloge (choix de la clé courante, clés retirées)
     * @param random           nonces
     */
    public PasetoGrantTokens(LocalKeyProvider keys, String registeredClient, Clock clock, SecureRandom random) {
        this.keys = Objects.requireNonNull(keys, "keys");
        this.registeredClient = Objects.requireNonNull(registeredClient, "registeredClient");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
    }

    // ----------------------------------------------------------------- codes

    @Override
    public String sealCode(Code c) {
        JsonObject o = Json.createObjectBuilder()
                .add("typ", "code")
                .add("tid", c.tid())
                .add("sub", c.sub().toString())
                .add("client_id", c.clientId())
                .add("redirect_uri", c.redirectUri())
                .add("code_challenge", c.codeChallenge())
                .add("jti", c.jti())
                .add("fam", c.fam())
                .add("auth_time", format(c.authTime()))
                .add("amr", array(c.amr()))
                .add("iat", format(c.iat()))
                .add("exp", format(c.exp()))
                .build();
        return seal(o, Pae.encode(CODE_CONTEXT, utf8(c.clientId()), utf8(c.redirectUri())));
    }

    @Override
    public Optional<Code> openCode(String token, String clientId, String redirectUri) {
        if (clientId == null || redirectUri == null) {
            return Optional.empty();
        }
        try {
            JsonObject o = open(token, Pae.encode(CODE_CONTEXT, utf8(clientId), utf8(redirectUri)));
            if (!"code".equals(StrictJson.string(o, "typ"))) {
                return Optional.empty();
            }
            Code c = new Code(tenant(o), UUID.fromString(StrictJson.string(o, "sub")),
                    StrictJson.string(o, "client_id"), StrictJson.string(o, "redirect_uri"),
                    matching(CHALLENGE, StrictJson.string(o, "code_challenge")), id(o, "jti"), id(o, "fam"),
                    instant(o, "auth_time"), StrictJson.stringList(o, "amr"), instant(o, "iat"), instant(o, "exp"));
            // Revendications contrôlées en plus de l'assertion implicite (défense en profondeur).
            return clientId.equals(c.clientId()) && redirectUri.equals(c.redirectUri()) ? Optional.of(c)
                    : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    // ----------------------------------------------------------------- rafraîchissement

    @Override
    public String sealRefresh(Refresh r) {
        JsonObject o = Json.createObjectBuilder()
                .add("typ", "refresh")
                .add("tid", r.tid())
                .add("sub", r.sub().toString())
                .add("client_id", r.clientId())
                .add("fam", r.fam())
                .add("jti", r.jti())
                .add("auth_time", format(r.authTime()))
                .add("amr", array(r.amr()))
                .add("iat", format(r.iat()))
                .add("exp", format(r.exp()))
                .build();
        return seal(o, Pae.encode(REFRESH_CONTEXT, utf8(registeredClient)));
    }

    @Override
    public Optional<Refresh> openRefresh(String token) {
        try {
            JsonObject o = open(token, Pae.encode(REFRESH_CONTEXT, utf8(registeredClient)));
            if (!"refresh".equals(StrictJson.string(o, "typ"))) {
                return Optional.empty();
            }
            return Optional.of(new Refresh(tenant(o), UUID.fromString(StrictJson.string(o, "sub")),
                    StrictJson.string(o, "client_id"), id(o, "fam"), id(o, "jti"), instant(o, "auth_time"),
                    StrictJson.stringList(o, "amr"), instant(o, "iat"), instant(o, "exp")));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    // ----------------------------------------------------------------- outils

    private String seal(JsonObject claims, byte[] implicitAssertion) {
        LocalKeyProvider.LocalKey key = keys.currentLocal(clock.instant());
        byte[] k = key.key();
        try {
            return PasetoV4Local.encrypt(claims.toString().getBytes(StandardCharsets.UTF_8), k,
                    new LocalKeyFooter(key.localKeyId()).toBytes(), implicitAssertion, random);
        } finally {
            java.util.Arrays.fill(k, (byte) 0);
        }
    }

    /** Pied lu pour choisir la clé (jeu fermé), puis authentification et déchiffrement. */
    private JsonObject open(String token, byte[] implicitAssertion) {
        LocalKeyFooter footer = LocalKeyFooter.parse(PasetoV4Local.unverifiedFooter(token));
        LocalKeyProvider.LocalKey key = keys.findLocal(footer.localKeyId(), clock.instant())
                .orElseThrow(InvalidTokenException::new);
        byte[] k = key.key();
        try {
            return StrictJson.object(PasetoV4Local.decrypt(token, k, implicitAssertion).message(), MAX_MESSAGE_BYTES);
        } finally {
            java.util.Arrays.fill(k, (byte) 0);
        }
    }

    /** {@code tid} : identifiant canonique d'un tenant d'établissement (ni absent, ni plateforme, ni « default »). */
    private static String tenant(JsonObject o) {
        String tid = StrictJson.string(o, "tid");
        if (!TenantIds.isTenant(tid)) {
            throw new IllegalArgumentException("tid");
        }
        return tid;
    }

    private static String id(JsonObject o, String name) {
        return matching(ID, StrictJson.string(o, name));
    }

    private static String matching(Pattern p, String value) {
        if (value == null || !p.matcher(value).matches()) {
            throw new IllegalArgumentException("valeur mal formée");
        }
        return value;
    }

    private static Instant instant(JsonObject o, String name) {
        return OffsetDateTime.parse(StrictJson.string(o, name), DateTimeFormatter.ISO_OFFSET_DATE_TIME).toInstant();
    }

    private static String format(Instant instant) {
        return instant.truncatedTo(ChronoUnit.SECONDS).toString();
    }

    private static JsonArrayBuilder array(List<String> values) {
        JsonArrayBuilder b = Json.createArrayBuilder();
        values.forEach(b::add);
        return b;
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
