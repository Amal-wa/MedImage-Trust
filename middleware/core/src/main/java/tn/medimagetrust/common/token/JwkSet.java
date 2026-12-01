package tn.medimagetrust.common.token;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonValue;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Jeu de clés publiques Ed25519 au format JWK (RFC 7517, RFC 8037), indexé par identifiant PASERK {@code k4.pid} :
 *
 * <pre>
 * {"keys":[{"kty":"OKP","crv":"Ed25519","x":"…","kid":"k4.pid.…","use":"sig","key_ops":["verify"]}]}
 * </pre>
 *
 * <p>À la lecture, une clé est <b>ignorée</b> (jamais acceptée par défaut) si : {@code kty} n'est pas {@code OKP},
 * {@code crv} n'est pas {@code Ed25519}, {@code x} ne décode pas en 32 octets, la clé contient une partie privée
 * ({@code d}), {@code use} est présent et différent de {@code sig}, {@code key_ops} est présent sans {@code verify},
 * ou {@code kid} n'est pas l'identifiant {@code k4.pid} recalculé depuis {@code x} (un identifiant ne peut pas désigner une
 * autre clé que la sienne).</p>
 */
public final class JwkSet {

    /** Taille maximale d'un jeu de clés lu. */
    public static final int MAX_BYTES = 64 * 1024;

    private final Map<String, PublicKey> keys;

    private JwkSet(Map<String, PublicKey> keys) {
        this.keys = Map.copyOf(keys);
    }

    /** Jeu formé des clés données ; l'identifiant de chacune ({@code paserkId}, champ JSON {@code kid}) est son k4.pid. */
    public static JwkSet of(Collection<PublicKey> publicKeys) {
        Map<String, PublicKey> map = new LinkedHashMap<>();
        for (PublicKey key : publicKeys) {
            map.put(Paserk.k4Pid(key), key);
        }
        return new JwkSet(map);
    }

    /** Clé d'identifiant PASERK {@code paserkId}, si elle est dans le jeu. */
    public Optional<PublicKey> find(String paserkId) {
        return paserkId == null ? Optional.empty() : Optional.ofNullable(keys.get(paserkId));
    }

    /** Identifiants PASERK des clés du jeu. */
    public Set<String> paserkIds() {
        return keys.keySet();
    }

    /** Sérialisation JWK, clés triées par identifiant PASERK. */
    public String toJson() {
        JsonArrayBuilder array = Json.createArrayBuilder();
        keys.keySet().stream().sorted().forEach(paserkId -> array.add(Json.createObjectBuilder()
                .add("kty", "OKP")
                .add("crv", "Ed25519")
                .add("x", Base64Url.encode(Ed25519Keys.raw(keys.get(paserkId))))
                .add("kid", paserkId)
                .add("use", "sig")
                .add("key_ops", Json.createArrayBuilder().add("verify"))));
        return Json.createObjectBuilder().add("keys", array).build().toString();
    }

    /**
     * Lit un jeu de clés ; les clés non conformes sont ignorées.
     *
     * @throws IllegalArgumentException document qui n'est pas un objet JSON {@code {"keys":[…]}}
     */
    public static JwkSet parse(byte[] json) {
        JsonObject root = StrictJson.object(json, MAX_BYTES);
        JsonValue keysValue = root.get("keys");
        if (!(keysValue instanceof JsonArray array)) {
            throw new IllegalArgumentException("Jeu de clés invalide");
        }
        Map<String, PublicKey> map = new LinkedHashMap<>();
        for (JsonValue item : array) {
            if (item instanceof JsonObject jwk) {
                accept(jwk).ifPresent(e -> map.putIfAbsent(e.getKey(), e.getValue()));
            }
        }
        return new JwkSet(map);
    }

    /** Lit un jeu de clés depuis une chaîne. */
    public static JwkSet parse(String json) {
        return parse(json == null ? null : json.getBytes(StandardCharsets.UTF_8));
    }

    private static Optional<Map.Entry<String, PublicKey>> accept(JsonObject jwk) {
        try {
            if (!"OKP".equals(StrictJson.optionalString(jwk, "kty"))
                    || !"Ed25519".equals(StrictJson.optionalString(jwk, "crv"))
                    || jwk.containsKey("d")) {
                return Optional.empty();
            }
            String use = StrictJson.optionalString(jwk, "use");
            if (use != null && !"sig".equals(use)) {
                return Optional.empty();
            }
            if (jwk.containsKey("key_ops")) {
                List<String> ops = StrictJson.stringList(jwk, "key_ops");
                if (!ops.contains("verify")) {
                    return Optional.empty();
                }
            }
            byte[] raw = Base64Url.decode(StrictJson.string(jwk, "x"));
            PublicKey key = Ed25519Keys.publicKey(raw);
            String paserkId = Paserk.k4Pid(key);
            if (!paserkId.equals(StrictJson.string(jwk, "kid"))) {
                return Optional.empty();
            }
            return Optional.of(Map.entry(paserkId, key));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
