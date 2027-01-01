-- =============================================================================
-- MedImage-Trust : iam sans état (phase 2). Après V3__iam.sql.
-- PostgreSQL 18. Voir middleware/iam/docs/iam.md (« iam sans état »).
--
-- Migration Flyway (configuration commune : middleware/db/flyway.conf), appliquée par le
-- déploiement avec le rôle propriétaire des migrations (scripts/prod/activate.sh), jamais
-- à la main. Transaction : celle de Flyway (group=true : toutes les migrations d'un
-- déploiement ensemble). Une migration publiée sur main ne change plus jamais.
--
-- 1. Codes d'autorisation et jetons de rafraîchissement ne sont plus stockés :
--    ce sont des jetons PASETO v4.local chiffrés (clé symétrique du magasin
--    Elytron). Les tables auth_code et refresh_token sont supprimées. Leur
--    usage unique passe par la liste partagée revoked_token : à chaque échange,
--    le jti présenté y est inscrit jusqu'à son expiration ; un jti déjà inscrit
--    est un rejeu, et la famille (fam) est inscrite à son tour.
-- 2. Compteurs de ralentissement par adresse IP et par identifiant inconnu :
--    table login_throttle, partagée par toutes les instances d'iam. La clé est
--    le HMAC-SHA256 de « portée:valeur » avec une clé secrète de 256 bits du
--    magasin Elytron, calculé par iam (ni adresse ni identifiant en clair ;
--    pseudonymisation par clé : sans la clé, parcourir l'espace des adresses
--    ne mène à rien ; les lignes inactives sont purgées). Les compteurs d'un
--    compte existant restent dans sa ligne (table account).
-- 3. iam_purge_expired purge aussi les compteurs inactifs depuis 1 h.
--
-- Les sessions ouvertes avant la migration (codes et jetons de rafraîchissement
-- stockés) sont perdues : l'utilisateur se reconnecte. Les jetons d'accès en
-- cours restent valides jusqu'à leur expiration (15 min au plus).
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.account') IS NULL OR to_regclass('public.revoked_token') IS NULL THEN
    RAISE EXCEPTION 'V4__iam_stateless : V3__iam.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Plus de codes ni de jetons de rafraîchissement en base.
-- ---------------------------------------------------------------------------
DROP TABLE IF EXISTS public.auth_code;
DROP TABLE IF EXISTS public.refresh_token;

COMMENT ON TABLE revoked_token IS
  'Liste partagée par iam et api : jti des jetons d''accès révoqués, jti des codes et jetons de rafraîchissement '
  'consommés (usage unique), familles révoquées (fam). Gardés jusqu''à leur expiration, puis purgés.';

-- ---------------------------------------------------------------------------
-- 2. Compteurs de ralentissement par adresse et par identifiant inconnu.
--    Mêmes colonnes et mêmes bornes que les compteurs de la table account.
-- ---------------------------------------------------------------------------
CREATE TABLE login_throttle (
  key_hash      BYTEA       PRIMARY KEY CHECK (length(key_hash) = 32),
  scope         TEXT        NOT NULL CHECK (scope IN ('IP', 'LOGIN')),
  failed_count  INTEGER     NOT NULL DEFAULT 0 CHECK (failed_count BETWEEN 0 AND 1000000),
  window_start  TIMESTAMPTZ,
  lockout_level INTEGER     NOT NULL DEFAULT 0 CHECK (lockout_level BETWEEN 0 AND 10),
  locked_until  TIMESTAMPTZ
);

COMMENT ON TABLE login_throttle IS
  'Ralentissement des connexions par adresse IP et par identifiant inconnu, partagé par les instances d''iam. '
  'key_hash = HMAC-SHA256(clé secrète d''iam, "<portée>:<valeur>") : aucune adresse ni identifiant en clair.';

-- ---------------------------------------------------------------------------
-- 3. Purge : révocations expirées, compteurs inactifs depuis 1 h (ni fenêtre
--    de comptage ni attente en cours). SECURITY DEFINER : iam_app n'a aucun
--    droit DELETE. Même signature : droits et propriétaire inchangés.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION iam_purge_expired(p_now TIMESTAMPTZ DEFAULT now()) RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  n BIGINT := 0;
  k BIGINT;
BEGIN
  IF p_now IS NULL OR p_now > now() + interval '1 minute' THEN
    RAISE EXCEPTION 'iam_purge_expired : instant invalide' USING ERRCODE = '22023';
  END IF;
  DELETE FROM public.revoked_token WHERE expires_at < p_now - interval '1 minute';
  GET DIAGNOSTICS k = ROW_COUNT; n := n + k;
  DELETE FROM public.login_throttle
   WHERE coalesce(greatest(window_start + interval '5 minutes', locked_until), '-infinity')
         < p_now - interval '1 hour';
  GET DIAGNOSTICS k = ROW_COUNT; n := n + k;
  RETURN n;
END
$$;

-- ---------------------------------------------------------------------------
-- Droits : iam_app crée une ligne (insert … on conflict do nothing), la lit
-- sous verrou (select … for no key update : droit UPDATE requis) et met à jour
-- les compteurs ; jamais la clé ni la portée ; aucun DELETE. api n'a aucun droit.
-- ---------------------------------------------------------------------------
REVOKE ALL ON login_throttle FROM PUBLIC;
REVOKE ALL ON FUNCTION iam_purge_expired(TIMESTAMPTZ) FROM PUBLIC;
GRANT SELECT, INSERT ON login_throttle TO iam_app;
GRANT UPDATE (failed_count, window_start, lockout_level, locked_until) ON login_throttle TO iam_app;
GRANT EXECUTE ON FUNCTION iam_purge_expired(TIMESTAMPTZ) TO iam_app;

ALTER TABLE    login_throttle                 OWNER TO iam_owner;
ALTER FUNCTION iam_purge_expired(TIMESTAMPTZ) OWNER TO iam_owner;
