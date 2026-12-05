package tn.medimagetrust.iam.keys;

import tn.medimagetrust.common.token.Paserk;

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
 * Calendrier des clés symétriques des jetons {@code v4.local}, comme {@link KeySchedule} pour les clés de signature :
 * chaque clé porte son activation dans son alias ({@code mit-local-<secondes Unix>}), sans état à part.
 *
 * <ul>
 *   <li>une clé future est déjà <b>acceptée</b> au déchiffrement (une instance dont l'horloge avance un peu peut
 *       chiffrer avec elle avant les autres) ;</li>
 *   <li>à son activation, elle devient la clé qui chiffre ;</li>
 *   <li>la précédente reste acceptée {@link #GRACE} (durée de vie maximale d'un jeton de rafraîchissement, 8 h,
 *       + 5 min), puis elle est retirée : un jeton qu'elle a chiffré est refusé.</li>
 * </ul>
 */
public final class LocalKeySchedule {

    /** Alias d'une clé symétrique dans le magasin. */
    public static final Pattern ALIAS = Pattern.compile("mit-local-([0-9]{10})");
    /** Durée d'acceptation d'une clé après son remplacement : 8 h (famille de rafraîchissement) + 5 min. */
    public static final Duration GRACE = Duration.ofHours(8).plusMinutes(5);

    /** Clé du calendrier. */
    public record Entry(LocalKeyProvider.LocalKey key, Instant activeFrom) {
        public Entry {
            Objects.requireNonNull(key, "key");
            Objects.requireNonNull(activeFrom, "activeFrom");
        }

        /** Entrée d'une clé brute de 32 octets ; l'identifiant {@code k4.lid} est calculé. */
        public static Entry of(byte[] raw, Instant activeFrom) {
            return new Entry(new LocalKeyProvider.LocalKey(Paserk.k4Lid(raw), raw), activeFrom);
        }
    }

    private final List<Entry> entries;

    public LocalKeySchedule(List<Entry> entries) {
        List<Entry> sorted = new ArrayList<>(entries);
        sorted.sort(Comparator.comparing(Entry::activeFrom));
        for (int i = 1; i < sorted.size(); i++) {
            if (sorted.get(i).activeFrom().equals(sorted.get(i - 1).activeFrom())) {
                throw new IllegalStateException("Deux clés symétriques avec la même activation");
            }
        }
        this.entries = List.copyOf(sorted);
    }

    /** Instant d'activation lu dans un alias, ou vide si l'alias n'est pas celui d'une clé symétrique. */
    public static Optional<Instant> activation(String alias) {
        Matcher m = alias == null ? null : ALIAS.matcher(alias);
        return m != null && m.matches() ? Optional.of(Instant.ofEpochSecond(Long.parseLong(m.group(1))))
                : Optional.empty();
    }

    /** Clé qui chiffre : la dernière activée à {@code now}. */
    public Optional<LocalKeyProvider.LocalKey> current(Instant now) {
        LocalKeyProvider.LocalKey current = null;
        for (Entry e : entries) {
            if (!e.activeFrom().isAfter(now)) {
                current = e.key();
            }
        }
        return Optional.ofNullable(current);
    }

    /** Clé acceptée au déchiffrement : future, courante, ou remplacée depuis moins de {@link #GRACE}. */
    public Optional<LocalKeyProvider.LocalKey> accepted(String localKeyId, Instant now) {
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i);
            Entry next = i + 1 < entries.size() ? entries.get(i + 1) : null;
            boolean replaced = next != null && !next.activeFrom().isAfter(now);
            boolean kept = !replaced || now.isBefore(next.activeFrom().plus(GRACE));
            if (kept && e.key().localKeyId().equals(localKeyId)) {
                return Optional.of(e.key());
            }
        }
        return Optional.empty();
    }

    /** Toutes les clés (outils, tests). */
    public List<Entry> entries() {
        return entries;
    }
}
