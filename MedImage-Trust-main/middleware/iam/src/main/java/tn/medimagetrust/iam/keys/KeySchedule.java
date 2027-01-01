package tn.medimagetrust.iam.keys;

import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.Paserk;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Calendrier des clés de signature : chaque clé porte son instant d'activation dans son alias
 * ({@code mit-sign-<secondes Unix>}). Rotation en deux temps, sans état à part :
 *
 * <ol>
 *   <li>la nouvelle clé est ajoutée avec une activation future : elle est <b>publiée</b> tout de suite dans
 *       {@code jwks.json}, mais ne signe pas encore ;</li>
 *   <li>à son activation (au moins 5 min plus tard, durée du cache de {@code jwks.json} chez api), elle devient la
 *       clé courante ; la précédente reste publiée {@link #GRACE} (durée de vie maximale d'un jeton + 5 min), puis
 *       disparaît : un jeton qu'elle a signé est alors refusé (401).</li>
 * </ol>
 *
 * <p>Le dossier v2.6 (§8.2) prévoit une nouvelle clé tous les 30 jours ({@link #ROTATION_PERIOD}).</p>
 */
public final class KeySchedule {

    /** Alias d'une clé de signature dans le magasin. */
    public static final Pattern ALIAS = Pattern.compile("mit-sign-([0-9]{10})");
    /** Durée de publication d'une clé après son remplacement : durée de vie maximale d'un jeton + 5 min. */
    public static final Duration GRACE = AccessTokenVerifier.MAX_LIFETIME.plus(Duration.ofMinutes(5));
    /** Délai entre publication et activation : durée du cache de {@code jwks.json} ({@code max-age=300}). */
    public static final Duration PUBLICATION_LEAD = Duration.ofMinutes(5);
    /** Période de rotation (dossier v2.6 §8.2). */
    public static final Duration ROTATION_PERIOD = Duration.ofDays(30);

    /** Clé du calendrier. */
    public record Entry(String paserkId, PublicKey publicKey, PrivateKey privateKey, Instant activeFrom) {
        public Entry {
            Objects.requireNonNull(publicKey, "publicKey");
            Objects.requireNonNull(privateKey, "privateKey");
            Objects.requireNonNull(activeFrom, "activeFrom");
            paserkId = Paserk.k4Pid(publicKey);
        }

        @Override
        public String toString() {
            return "Entry[" + paserkId + ", " + activeFrom + "]";
        }
    }

    private final List<Entry> entries;

    public KeySchedule(List<Entry> entries) {
        List<Entry> sorted = new ArrayList<>(entries);
        sorted.sort(Comparator.comparing(Entry::activeFrom));
        for (int i = 1; i < sorted.size(); i++) {
            if (sorted.get(i).activeFrom().equals(sorted.get(i - 1).activeFrom())) {
                throw new IllegalStateException("Deux clés de signature avec la même activation");
            }
        }
        this.entries = List.copyOf(sorted);
    }

    /** Instant d'activation lu dans un alias, ou vide si l'alias n'est pas celui d'une clé de signature. */
    public static Optional<Instant> activation(String alias) {
        Matcher m = alias == null ? null : ALIAS.matcher(alias);
        return m != null && m.matches() ? Optional.of(Instant.ofEpochSecond(Long.parseLong(m.group(1))))
                : Optional.empty();
    }

    /** Clé courante : la dernière activée à {@code now}. */
    public Optional<Entry> current(Instant now) {
        Entry current = null;
        for (Entry e : entries) {
            if (!e.activeFrom().isAfter(now)) {
                current = e;
            }
        }
        return Optional.ofNullable(current);
    }

    /** Clés publiées : futures (annoncées), courante, et précédentes remplacées depuis moins de {@link #GRACE}. */
    public List<Entry> published(Instant now) {
        List<Entry> out = new ArrayList<>();
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i);
            Entry next = i + 1 < entries.size() ? entries.get(i + 1) : null;
            boolean replaced = next != null && !next.activeFrom().isAfter(now);
            if (!replaced || now.isBefore(next.activeFrom().plus(GRACE))) {
                out.add(e);
            }
        }
        return List.copyOf(out);
    }

    /** Toutes les clés (outils). */
    public List<Entry> entries() {
        return entries;
    }
}
