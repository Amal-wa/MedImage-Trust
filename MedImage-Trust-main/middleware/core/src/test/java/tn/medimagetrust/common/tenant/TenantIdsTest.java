package tn.medimagetrust.common.tenant;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC02")
@DisplayName("Identifiants de tenant : forme canonique seule, plateforme jamais acceptée comme tenant")
class TenantIdsTest {

    @Test
    @DisplayName("UUID canonique en minuscules : accepté")
    void canonical() {
        String id = "6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04";
        assertEquals(Optional.of(UUID.fromString(id)), TenantIds.parse(id));
        assertTrue(TenantIds.isTenant(id));
    }

    @Test
    @DisplayName("Absent, vide, majuscules, sans tirets, raccourci, espaces, plateforme : refusés")
    void refused() {
        for (String text : new String[] {null, "", "default", "6F1C2A9E-4B7D-4E10-9A3C-5D2F8E7B1A04",
                "6f1c2a9e4b7d4e109a3c5d2f8e7b1a04", "6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a0", " 6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04",
                "6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04\n", "1-1-1-1-1", TenantIds.PLATFORM.toString()}) {
            assertFalse(TenantIds.isTenant(text), String.valueOf(text));
        }
    }
}
