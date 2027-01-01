package tn.medimagetrust.common.token;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;

import java.io.IOException;
import java.io.InputStream;
import java.util.HexFormat;

/** Lecture des fichiers de vecteurs officiels de {@code src/test/resources/vectors/}. */
final class Vectors {

    private Vectors() {
    }

    static JsonObject load(String name) throws IOException {
        try (InputStream in = Vectors.class.getResourceAsStream("/vectors/" + name)) {
            if (in == null) {
                throw new IOException("Vecteurs absents : " + name);
            }
            try (JsonReader reader = Json.createReader(in)) {
                return reader.readObject();
            }
        }
    }

    static byte[] hex(String hex) {
        return HexFormat.of().parseHex(hex);
    }
}
