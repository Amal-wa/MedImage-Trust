package tn.medimagetrust.common.security;

import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.token.JwkSet;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Clés publiques d'iam, lues sur son point JWK ({@code /.well-known/jwks.json}) par {@link HttpClient}.
 *
 * <ul>
 *   <li>HTTPS obligatoire, délai de 3 s (connexion et réponse), aucune redirection suivie, corps limité à 64 Kio.</li>
 *   <li>Cache de <b>5 min</b> ; à son expiration, rechargement à la requête suivante.</li>
 *   <li>Sur un identifiant de clé ({@code paserkId}) inconnu : rechargement, mais <b>au plus une tentative toutes
 *       les 30 s</b> (un attaquant qui envoie des identifiants aléatoires ne peut pas faire marteler iam).</li>
 *   <li>Si iam est injoignable : l'ancien jeu reste utilisé jusqu'à <b>1 h</b> après son expiration ; au-delà, ou si
 *       aucun jeu n'a jamais été lu, toute clé est introuvable et les jetons sont refusés.</li>
 * </ul>
 */
public final class JwksKeyResolver implements PublicKeyResolver {

    /** Durée de validité du cache. */
    static final Duration CACHE_TTL = Duration.ofMinutes(5);

    /** Intervalle minimal entre deux tentatives de lecture. */
    static final Duration MIN_REFRESH_INTERVAL = Duration.ofSeconds(30);

    /** Durée pendant laquelle un jeu expiré reste utilisable si iam est injoignable. */
    static final Duration STALE_GRACE = Duration.ofHours(1);

    /** Délai de connexion et de réponse. */
    static final Duration TIMEOUT = Duration.ofSeconds(3);

    private final URI uri;
    private final HttpClient client;
    private final Clock clock;

    private JwkSet keys;
    private Instant fetchedAt;
    private Instant lastAttempt;

    /**
     * Résolveur de production : HTTPS seulement.
     *
     * @throws IllegalArgumentException URL absente ou qui n'est pas en {@code https}
     */
    public JwksKeyResolver(URI uri) {
        this(uri, defaultClient(), Clock.systemUTC(), false);
    }

    /**
     * Constructeur des tests : {@code allowLoopbackHttp} autorise {@code http} vers l'adresse de bouclage seulement
     * (faux serveur local {@code com.sun.net.httpserver}).
     */
    JwksKeyResolver(URI uri, HttpClient client, Clock clock, boolean allowLoopbackHttp) {
        Objects.requireNonNull(uri, "uri");
        boolean https = "https".equalsIgnoreCase(uri.getScheme());
        boolean loopbackHttp = allowLoopbackHttp && "http".equalsIgnoreCase(uri.getScheme()) && isLoopback(uri);
        if ((!https && !loopbackHttp) || uri.getHost() == null || uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("URL du jeu de clés : https attendu");
        }
        this.uri = uri;
        this.client = Objects.requireNonNull(client, "client");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    static HttpClient defaultClient() {
        return HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @Override
    public synchronized Optional<PublicKey> resolve(String paserkId) {
        Instant now = clock.instant();
        boolean expired = keys == null || !now.isBefore(fetchedAt.plus(CACHE_TTL));
        boolean unknown = keys == null || keys.find(paserkId).isEmpty();
        if ((expired || unknown) && mayAttempt(now)) {
            refresh(now);
        }
        if (keys == null || now.isAfter(fetchedAt.plus(CACHE_TTL).plus(STALE_GRACE))) {
            return Optional.empty();
        }
        return keys.find(paserkId);
    }

    private boolean mayAttempt(Instant now) {
        return lastAttempt == null || !now.isBefore(lastAttempt.plus(MIN_REFRESH_INTERVAL));
    }

    private void refresh(Instant now) {
        lastAttempt = now;
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(TIMEOUT)
                .header("Accept", "application/json")
                .GET()
                .build();
        try {
            HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream body = response.body()) {
                if (response.statusCode() != 200) {
                    SafeLog.warn("Jeu de clés d'iam non lu : statut {0}", response.statusCode());
                    return;
                }
                byte[] bytes = body.readNBytes(JwkSet.MAX_BYTES + 1);
                if (bytes.length > JwkSet.MAX_BYTES) {
                    SafeLog.warn("Jeu de clés d'iam non lu : document trop grand");
                    return;
                }
                keys = JwkSet.parse(bytes);
                fetchedAt = now;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            SafeLog.warn("Jeu de clés d'iam non lu : lecture interrompue");
        } catch (IOException | RuntimeException e) {
            SafeLog.warn("Jeu de clés d'iam injoignable ou invalide : {0}", e.getClass().getSimpleName());
        }
    }

    private static boolean isLoopback(URI uri) {
        try {
            return uri.getHost() != null && InetAddress.getByName(uri.getHost()).isLoopbackAddress();
        } catch (IOException e) {
            return false;
        }
    }
}
