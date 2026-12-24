package tn.medimagetrust.api.data;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

/**
 * Page d'une liste triée de la plus récente à la plus ancienne, puis par identifiant.
 *
 * @param rows lignes de la page
 * @param next position de la dernière ligne, si d'autres suivent
 */
public record Page<T>(List<T> rows, Optional<Position> next) {

    /** Taille d'une page si la requête n'en demande pas. */
    public static final int DEFAULT_SIZE = 50;
    /** Taille maximale d'une page. */
    public static final int MAX_SIZE = 100;

    /**
     * Place d'une ligne dans la liste. Le curseur remis au client est cette place, en base64url : ni secret ni droit. La
     * page suivante est toujours cherchée dans le tenant du jeton ; un curseur modifié ne montre rien de plus.
     */
    public record Position(Instant at, UUID id) {

        /** Avant la première ligne. PostgreSQL garde des microsecondes : aucune date de la base n'est plus tardive. */
        public static final Position START = new Position(Instant.parse("9999-01-01T00:00:00Z"), new UUID(0, 0));

        private static final int BYTES = 24;

        /** Curseur : microsecondes depuis 1970 (8 octets), puis identifiant (16 octets). */
        public String cursor() {
            long micros = Math.addExact(Math.multiplyExact(at.getEpochSecond(), 1_000_000L), at.getNano() / 1_000);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(ByteBuffer.allocate(BYTES).putLong(micros)
                    .putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array());
        }

        /** @throws IllegalArgumentException forme inattendue */
        public static Position of(String cursor) {
            byte[] raw = Base64.getUrlDecoder().decode(cursor);
            if (raw.length != BYTES) {
                throw new IllegalArgumentException("Curseur invalide");
            }
            ByteBuffer in = ByteBuffer.wrap(raw);
            long micros = in.getLong();
            Position p = new Position(Instant.ofEpochSecond(Math.floorDiv(micros, 1_000_000L),
                    Math.floorMod(micros, 1_000_000L) * 1_000), new UUID(in.getLong(), in.getLong()));
            if (p.at.isBefore(Instant.EPOCH) || p.at.isAfter(START.at) || !p.cursor().equals(cursor)) {
                throw new IllegalArgumentException("Curseur invalide");
            }
            return p;
        }
    }

    /** Page de {@code size} lignes, à partir de {@code size + 1} lignes lues : la ligne en trop dit qu'il y a une suite. */
    static <T> Page<T> of(List<T> read, int size, Function<T, Position> position) {
        if (read.size() <= size) {
            return new Page<>(List.copyOf(read), Optional.empty());
        }
        List<T> rows = List.copyOf(read.subList(0, size));
        return new Page<>(rows, Optional.of(position.apply(rows.getLast())));
    }
}
