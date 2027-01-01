package tn.medimagetrust.api.data;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.api.data.Page.Position;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@DisplayName("Pagination par curseur")
class PageTest {

    @Test
    @DisplayName("Le curseur redonne exactement la position, à la microseconde")
    void roundTrip() {
        for (String at : List.of("1970-01-01T00:00:00Z", "2026-12-22T10:11:12.123456Z", "9998-12-31T23:59:59.999999Z")) {
            Position p = new Position(Instant.parse(at), UUID.randomUUID());
            assertEquals(p, Position.of(p.cursor()));
        }
        assertEquals(Position.START, Position.of(Position.START.cursor()));
    }

    @Test
    @DisplayName("Curseur tronqué, allongé, hors bornes ou d'un autre alphabet : refusé")
    void malformed() {
        String good = new Position(Instant.parse("2026-12-22T10:11:12Z"), UUID.randomUUID()).cursor();
        byte[] negative = new byte[24];
        negative[0] = (byte) 0x80;
        byte[] far = new byte[24];
        far[0] = 0x7F;
        for (String bad : List.of("", "x", good.substring(1), good + "AAAA", good + "=", good.substring(0, 31) + "+",
                good.substring(0, 31) + "\n", Base64.getUrlEncoder().encodeToString(negative),
                Base64.getUrlEncoder().encodeToString(far))) {
            assertThrows(IllegalArgumentException.class, () -> Position.of(bad), bad);
        }
    }

    @Test
    @DisplayName("La ligne lue en trop annonce une suite ; page exacte ou incomplète : pas de suite")
    void next() {
        Position[] at = new Position[3];
        for (int i = 0; i < 3; i++) {
            at[i] = new Position(Instant.ofEpochSecond(i), new UUID(0, i));
        }
        Page<Integer> more = Page.of(List.of(0, 1, 2), 2, i -> at[i]);
        assertEquals(List.of(0, 1), more.rows());
        assertEquals(Optional.of(at[1]), more.next());
        assertEquals(new Page<>(List.of(0, 1), Optional.empty()), Page.of(List.of(0, 1), 2, i -> at[i]));
        assertEquals(new Page<>(List.of(), Optional.empty()), Page.of(List.<Integer>of(), 2, i -> at[i]));
    }
}
