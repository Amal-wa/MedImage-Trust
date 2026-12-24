package tn.medimagetrust.common.token;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonConfig;
import jakarta.json.JsonNumber;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.json.stream.JsonParser;
import jakarta.json.stream.JsonParserFactory;

import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.Map;

/**
 * Lecture JSON stricte (JSON-P de la plateforme) : UTF-8 valide, un seul objet sans contenu après lui, clés en
 * double refusées (contrôle explicite, plus {@link JsonConfig.KeyStrategy#NONE} demandé au parseur), profondeur
 * limitée à 8. Toute anomalie lève {@link IllegalArgumentException}.
 */
public final class StrictJson {

    private static final JsonParserFactory FACTORY =
            Json.createParserFactory(Map.of(JsonConfig.KEY_STRATEGY, JsonConfig.KeyStrategy.NONE));

    private StrictJson() {
    }

    /** Objet JSON lu depuis des octets UTF-8 d'au plus {@code maxBytes} octets. */
    public static JsonObject object(byte[] utf8, int maxBytes) {
        if (utf8 == null || utf8.length == 0 || utf8.length > maxBytes) {
            throw new IllegalArgumentException("JSON invalide");
        }
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(utf8)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("JSON invalide");
        }
        try (JsonParser parser = FACTORY.createParser(new StringReader(text))) {
            if (!parser.hasNext() || parser.next() != JsonParser.Event.START_OBJECT) {
                throw new IllegalArgumentException("JSON invalide");
            }
            JsonObject object = readObject(parser, 1);
            if (parser.hasNext()) {
                throw new IllegalArgumentException("JSON invalide");
            }
            return object;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("JSON invalide");
        }
    }

    /** Profondeur maximale d'imbrication acceptée. */
    private static final int MAX_DEPTH = 8;

    /**
     * Lit un objet dont {@code START_OBJECT} vient d'être consommé. Les clés en double sont détectées ici, événement
     * par événement : la lecture d'objet de JSON-P garde silencieusement la dernière valeur.
     */
    private static JsonObject readObject(JsonParser parser, int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("JSON invalide");
        }
        JsonObjectBuilder builder = Json.createObjectBuilder();
        Set<String> keys = new HashSet<>();
        while (true) {
            JsonParser.Event event = parser.next();
            if (event == JsonParser.Event.END_OBJECT) {
                return builder.build();
            }
            if (event != JsonParser.Event.KEY_NAME) {
                throw new IllegalArgumentException("JSON invalide");
            }
            String key = parser.getString();
            if (!keys.add(key)) {
                throw new IllegalArgumentException("JSON invalide : clé en double");
            }
            builder.add(key, readValue(parser, parser.next(), depth));
        }
    }

    private static JsonArray readArray(JsonParser parser, int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("JSON invalide");
        }
        JsonArrayBuilder builder = Json.createArrayBuilder();
        while (true) {
            JsonParser.Event event = parser.next();
            if (event == JsonParser.Event.END_ARRAY) {
                return builder.build();
            }
            builder.add(readValue(parser, event, depth));
        }
    }

    private static JsonValue readValue(JsonParser parser, JsonParser.Event event, int depth) {
        return switch (event) {
            case START_OBJECT -> readObject(parser, depth + 1);
            case START_ARRAY -> readArray(parser, depth + 1);
            case VALUE_STRING -> Json.createValue(parser.getString());
            case VALUE_NUMBER -> Json.createValue(parser.getBigDecimal());
            case VALUE_TRUE -> JsonValue.TRUE;
            case VALUE_FALSE -> JsonValue.FALSE;
            case VALUE_NULL -> JsonValue.NULL;
            default -> throw new IllegalArgumentException("JSON invalide");
        };
    }

    /** Chaîne obligatoire. */
    public static String string(JsonObject o, String name) {
        JsonValue v = o.get(name);
        if (!(v instanceof JsonString s)) {
            throw new IllegalArgumentException("Champ invalide");
        }
        return s.getString();
    }

    /** Chaîne facultative (null si absente) ; un autre type est refusé. */
    public static String optionalString(JsonObject o, String name) {
        JsonValue v = o.get(name);
        if (v == null) {
            return null;
        }
        if (!(v instanceof JsonString s)) {
            throw new IllegalArgumentException("Champ invalide");
        }
        return s.getString();
    }

    /** Entier strictement positif facultatif (null si absent) ; un autre type, une fraction ou un dépassement est refusé. */
    public static Integer optionalPositiveInt(JsonObject o, String name) {
        JsonValue v = o.get(name);
        if (v == null) {
            return null;
        }
        if (!(v instanceof JsonNumber n)) {
            throw new IllegalArgumentException("Champ invalide");
        }
        int value;
        try {
            value = n.intValueExact();
        } catch (ArithmeticException e) {
            throw new IllegalArgumentException("Champ invalide");
        }
        if (value < 1) {
            throw new IllegalArgumentException("Champ invalide");
        }
        return value;
    }

    /** Liste de chaînes facultative (vide si absente) ; tout élément non chaîne est refusé. */
    public static List<String> stringList(JsonObject o, String name) {
        JsonValue v = o.get(name);
        if (v == null) {
            return List.of();
        }
        if (!(v instanceof JsonArray array)) {
            throw new IllegalArgumentException("Champ invalide");
        }
        List<String> out = new ArrayList<>(array.size());
        for (JsonValue item : array) {
            if (!(item instanceof JsonString s)) {
                throw new IllegalArgumentException("Champ invalide");
            }
            out.add(s.getString());
        }
        return List.copyOf(out);
    }
}
