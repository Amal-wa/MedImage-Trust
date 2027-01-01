package tn.medimagetrust.watermark;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

class WatermarkMessagesTest {

    private static void verifierSansValeur(WatermarkFormatException e, WatermarkFormatException.Code attendu) {
        assertEquals(attendu, e.code());
        assertNotNull(e.getMessage());
        assertFalse(e.getMessage().matches(".*\\d.*"), "le message ne doit contenir aucun chiffre");
    }

    @Test
    void typeDeFluxInconnu() {
        verifierSansValeur(assertThrows(WatermarkFormatException.class, () -> FlowType.fromCode((byte) 0x7F)),
                WatermarkFormatException.Code.TYPE_DE_FLUX_INCONNU);
    }

    @Tag("SEC-K03")
    @Test
    void longueurInvalide() {
        verifierSansValeur(assertThrows(WatermarkFormatException.class, () -> WatermarkPayload.fromBytes(new byte[100])),
                WatermarkFormatException.Code.LONGUEUR_INVALIDE);
        verifierSansValeur(assertThrows(WatermarkFormatException.class, () ->
                WatermarkPayload.serializeUnsignedHeader(1, 100, UUID.randomUUID(), Instant.now(), FlowType.CLINICAL,
                        new byte[5], new byte[32], new byte[32], new byte[16])),
                WatermarkFormatException.Code.LONGUEUR_INVALIDE);
    }

    @Tag("SEC-K03")
    @Test
    void versionNonSupportee() {
        byte[] brut = new byte[WatermarkPayload.TOTAL_SIZE];
        brut[0] = 0x09;
        verifierSansValeur(assertThrows(WatermarkFormatException.class, () -> WatermarkPayload.fromBytes(brut)),
                WatermarkFormatException.Code.VERSION_NON_SUPPORTEE);
        verifierSansValeur(assertThrows(WatermarkFormatException.class, () ->
                new WatermarkPayload((byte) 0x09, 1, 100, UUID.randomUUID(), Instant.now(), FlowType.CLINICAL,
                        new byte[32], new byte[32], new byte[32], new byte[16], new byte[64])),
                WatermarkFormatException.Code.VERSION_NON_SUPPORTEE);
    }

    /** Octets non authentifiés : sans borne, la date lèverait une DateTimeException non prévue par l'appelant. */
    @Test
    void dateHorsPlage() {
        byte[] brut = new byte[WatermarkPayload.TOTAL_SIZE];
        brut[0] = WatermarkPayload.VERSION_1;
        brut[31] = FlowType.CLINICAL.code();
        for (long date : new long[] {Long.MIN_VALUE, -1, WatermarkPayload.MAX_EPOCH_SECOND + 1, Long.MAX_VALUE}) {
            java.nio.ByteBuffer.wrap(brut).putLong(23, date);
            verifierSansValeur(assertThrows(WatermarkFormatException.class, () -> WatermarkPayload.fromBytes(brut)),
                    WatermarkFormatException.Code.DATE_HORS_PLAGE);
        }
        java.nio.ByteBuffer.wrap(brut).putLong(23, WatermarkPayload.MAX_EPOCH_SECOND);
        WatermarkPayload.fromBytes(brut);
    }

    @Test
    void kidHorsPlage() {
        verifierSansValeur(assertThrows(WatermarkFormatException.class, () ->
                new WatermarkPayload(WatermarkPayload.VERSION_1, 70_000, 100, UUID.randomUUID(), Instant.now(),
                        FlowType.CLINICAL, new byte[32], new byte[32], new byte[32], new byte[16], new byte[64])),
                WatermarkFormatException.Code.KID_HORS_PLAGE);
    }

    /**
     * Garde-fou à la place d'une règle ArchUnit : ArchUnit lit le bytecode, où la concaténation de texte devient un
     * appel dynamique qu'il ne sait pas relier à un message d'exception. On lit donc les sources du package.
     */
    @Test
    void aucunMessageDExceptionParConcatenation() throws IOException {
        Path dossier = Path.of("src/main/java/tn/medimagetrust/watermark");
        Pattern lancer = Pattern.compile("new\\s+\\w*(Exception|Error)\\s*\\(([^;]*)\\)\\s*;");
        List<Path> fichiers;
        try (Stream<Path> s = Files.list(dossier)) {
            fichiers = s.filter(p -> p.toString().endsWith(".java")).toList();
        }
        assertFalse(fichiers.isEmpty());
        for (Path f : fichiers) {
            Matcher m = lancer.matcher(Files.readString(f, StandardCharsets.UTF_8));
            while (m.find()) {
                assertFalse(m.group(2).contains("+"),
                        "message d'exception construit par concaténation dans " + f.getFileName());
            }
        }
    }
}
