-- =============================================================================
-- MedImage-Trust : comptes et jetons du fournisseur d'identité iam (SEC01, SEC02)
-- Packages Java associés : tn.medimagetrust.iam.store.data (dépôts Jakarta Data), common.security.data
-- PostgreSQL 18. Voir middleware/iam/docs/iam.md et middleware/README.md.
--
-- Migration Flyway (configuration commune : middleware/db/flyway.conf), appliquée par le
-- déploiement avec le rôle propriétaire des migrations (scripts/prod/activate.sh), jamais
-- à la main. Transaction : celle de Flyway (group=true : toutes les migrations d'un
-- déploiement ensemble). Une migration publiée sur main ne change plus jamais.
-- Les tables et fonctions sont ensuite transférées au rôle "iam_owner", sans
-- connexion (NOLOGIN) : aucun compte ne se connecte en propriétaire.
--
-- Rôles (tous NOLOGIN, sans mot de passe ; créés d'avance en production par
-- scripts/prod/bootstrap-postgres.sh, liste middleware/db/roles.conf ; les comptes de
-- connexion aussi, jamais dans le dépôt) :
--   iam_app            : WAR iam. Lit les comptes, ne met à jour que les colonnes
--                        de connexion (condensat, TOTP, compteurs) ; jamais les
--                        rôles, l'établissement ni l'identifiant ; aucun DELETE.
--   iam_admin          : création des comptes et changement de rôle (outil CLI).
--   revocation_reader  : WAR api. Lit revoked_token, rien d'autre.
--
-- Aucun nom ni adresse : le compte est un uuid pseudonyme (le « sub » des jetons)
-- et un identifiant de connexion opaque. Tous les jetons et codes sont stockés
-- sous forme de condensat (SHA-256) ou chiffrés (secret TOTP, AES-256-GCM).
-- =============================================================================

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_owner') THEN
    CREATE ROLE iam_owner NOLOGIN;          -- propriétaire, sans connexion
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_app') THEN
    CREATE ROLE iam_app NOLOGIN;            -- WAR iam
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_admin') THEN
    CREATE ROLE iam_admin NOLOGIN;          -- outil de création des comptes
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'revocation_reader') THEN
    CREATE ROLE revocation_reader NOLOGIN;  -- WAR api : lecture de revoked_token
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- Comptes. password_phc : Argon2id au format PHC, calculé sur SHA3-224 du mot
-- de passe normalisé (voir iam.password). totp_* : secret chiffré AES-256-GCM
-- (nonce 12 ‖ chiffré 20 ‖ étiquette 16 = 48 octets), AAD "MIT-TOTP-v1" ‖ id.
-- ---------------------------------------------------------------------------
CREATE TABLE account (
  id                   UUID        PRIMARY KEY,
  login                TEXT        NOT NULL UNIQUE CHECK (login ~ '^[a-z0-9][a-z0-9._-]{2,63}$'),
  password_phc         TEXT        NOT NULL CHECK (password_phc ~
                         '^\$argon2id\$v=19\$m=[1-9][0-9]{3,6},t=[1-9][0-9]?,p=[1-9][0-9]?\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'),
  totp_secret_enc      BYTEA       CHECK (totp_secret_enc IS NULL OR length(totp_secret_enc) = 48),
  totp_confirmed       BOOLEAN     NOT NULL DEFAULT false,
  totp_pending_enc     BYTEA       CHECK (totp_pending_enc IS NULL OR length(totp_pending_enc) = 48),
  totp_last_step       BIGINT      NOT NULL DEFAULT 0 CHECK (totp_last_step >= 0),
  roles                TEXT[]      NOT NULL CHECK (cardinality(roles) BETWEEN 1 AND 6 AND roles <@ ARRAY[
                         'clinicien','specialiste','chercheur','responsable_securite','administrateur','service']),
  etab                 TEXT        NOT NULL CHECK (etab ~ '^[A-Za-z0-9._:-]{1,32}$'),
  failed_count         INTEGER     NOT NULL DEFAULT 0 CHECK (failed_count BETWEEN 0 AND 1000000),
  failure_window_start TIMESTAMPTZ,
  lockout_level        INTEGER     NOT NULL DEFAULT 0 CHECK (lockout_level BETWEEN 0 AND 10),
  locked_until         TIMESTAMPTZ,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (totp_confirmed = false OR totp_secret_enc IS NOT NULL)
);

COMMENT ON TABLE account IS
  'Comptes pseudonymes : aucun nom ni adresse. id = sub des jetons d''accès.';

-- ---------------------------------------------------------------------------
-- Codes d'autorisation (OAuth 2.1) : condensat SHA-256 du code de 256 bits,
-- usage unique, 60 s, liés au client, à la redirect_uri et au challenge PKCE.
-- family_id / access_jti : ce que l'échange a émis, révoqué si le code est rejoué.
-- ---------------------------------------------------------------------------
CREATE TABLE auth_code (
  code_hash      BYTEA       PRIMARY KEY CHECK (length(code_hash) = 32),
  account_id     UUID        NOT NULL REFERENCES account (id),
  client_id      TEXT        NOT NULL CHECK (client_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  redirect_uri   TEXT        NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 512),
  code_challenge TEXT        NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
  auth_time      TIMESTAMPTZ NOT NULL,
  amr            TEXT[]      NOT NULL CHECK (cardinality(amr) BETWEEN 1 AND 4),
  expires_at     TIMESTAMPTZ NOT NULL,
  used_at        TIMESTAMPTZ,
  family_id      UUID,
  access_jti     TEXT        CHECK (access_jti IS NULL OR access_jti ~ '^[A-Za-z0-9_-]{16,64}$'),
  access_exp     TIMESTAMPTZ
);

-- ---------------------------------------------------------------------------
-- Jetons de rafraîchissement : opaques (256 bits), condensat SHA-256, rotation
-- à chaque usage. Une famille par connexion ; réutilisation d'un ancien jeton =>
-- toute la famille est révoquée. expires_at : 15 min d'inactivité ;
-- family_expires_at : 8 h au plus après la connexion (dossier v2.6, SEC02).
-- ---------------------------------------------------------------------------
CREATE TABLE refresh_token (
  token_hash        BYTEA       PRIMARY KEY CHECK (length(token_hash) = 32),
  family_id         UUID        NOT NULL,
  account_id        UUID        NOT NULL REFERENCES account (id),
  client_id         TEXT        NOT NULL CHECK (client_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  auth_time         TIMESTAMPTZ NOT NULL,
  amr               TEXT[]      NOT NULL CHECK (cardinality(amr) BETWEEN 1 AND 4),
  issued_at         TIMESTAMPTZ NOT NULL,
  expires_at        TIMESTAMPTZ NOT NULL,
  family_expires_at TIMESTAMPTZ NOT NULL,
  used_at           TIMESTAMPTZ,
  revoked_at        TIMESTAMPTZ,
  access_jti        TEXT        CHECK (access_jti IS NULL OR access_jti ~ '^[A-Za-z0-9_-]{16,64}$'),
  access_exp        TIMESTAMPTZ,
  CHECK (expires_at <= family_expires_at)
);
CREATE INDEX refresh_token_family ON refresh_token (family_id);

-- ---------------------------------------------------------------------------
-- Codes de secours : 10 par compte, Argon2id (PHC), usage unique.
-- ---------------------------------------------------------------------------
CREATE TABLE recovery_code (
  id         BIGSERIAL   PRIMARY KEY,
  account_id UUID        NOT NULL REFERENCES account (id),
  code_phc   TEXT        NOT NULL CHECK (code_phc ~
               '^\$argon2id\$v=19\$m=[1-9][0-9]{3,6},t=[1-9][0-9]?,p=[1-9][0-9]?\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  used_at    TIMESTAMPTZ
);
CREATE INDEX recovery_code_account ON recovery_code (account_id) WHERE used_at IS NULL;

-- ---------------------------------------------------------------------------
-- Jetons d'accès révoqués (jti), gardés jusqu'à leur expiration. Lus par api et
-- iam (common.security.RepositoryTokenRevocationList), écrits par iam seul.
-- ---------------------------------------------------------------------------
CREATE TABLE revoked_token (
  jti        TEXT        PRIMARY KEY CHECK (jti ~ '^[A-Za-z0-9_-]{16,64}$'),
  expires_at TIMESTAMPTZ NOT NULL
);

-- ---------------------------------------------------------------------------
-- Purge des entrées expirées. SECURITY DEFINER : iam_app n'a aucun droit DELETE.
-- Une révocation est gardée 1 min après l'expiration du jeton (tolérance
-- d'horloge de 30 s de AccessTokenVerifier, avec marge).
-- ---------------------------------------------------------------------------
CREATE FUNCTION iam_purge_expired(p_now TIMESTAMPTZ DEFAULT now()) RETURNS BIGINT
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
  DELETE FROM public.auth_code WHERE expires_at < p_now - interval '1 hour';
  GET DIAGNOSTICS k = ROW_COUNT; n := n + k;
  DELETE FROM public.refresh_token WHERE family_expires_at < p_now - interval '1 hour';
  GET DIAGNOSTICS k = ROW_COUNT; n := n + k;
  RETURN n;
END
$$;

-- ---------------------------------------------------------------------------
-- Droits
-- ---------------------------------------------------------------------------
REVOKE ALL ON account, auth_code, refresh_token, recovery_code, revoked_token FROM PUBLIC;
REVOKE ALL ON FUNCTION iam_purge_expired(TIMESTAMPTZ) FROM PUBLIC;

GRANT SELECT ON account TO iam_app;
GRANT UPDATE (password_phc, totp_secret_enc, totp_confirmed, totp_pending_enc, totp_last_step,
              failed_count, failure_window_start, lockout_level, locked_until) ON account TO iam_app;
GRANT SELECT, INSERT ON auth_code TO iam_app;
GRANT UPDATE (used_at, family_id, access_jti, access_exp) ON auth_code TO iam_app;
GRANT SELECT, INSERT ON refresh_token TO iam_app;
GRANT UPDATE (used_at, revoked_at, access_jti, access_exp) ON refresh_token TO iam_app;
GRANT SELECT, INSERT ON recovery_code TO iam_app;
GRANT UPDATE (used_at) ON recovery_code TO iam_app;
GRANT USAGE ON SEQUENCE recovery_code_id_seq TO iam_app;
GRANT SELECT, INSERT ON revoked_token TO iam_app;
GRANT EXECUTE ON FUNCTION iam_purge_expired(TIMESTAMPTZ) TO iam_app;

GRANT SELECT, INSERT ON account TO iam_admin;
GRANT UPDATE (roles, etab, locked_until, failed_count, lockout_level) ON account TO iam_admin;
GRANT SELECT, INSERT ON recovery_code TO iam_admin;
GRANT USAGE ON SEQUENCE recovery_code_id_seq TO iam_admin;

GRANT SELECT ON revoked_token TO revocation_reader;

-- ---------------------------------------------------------------------------
-- Propriété : tout passe à iam_owner (NOLOGIN).
-- ---------------------------------------------------------------------------
ALTER TABLE    account                             OWNER TO iam_owner;
ALTER TABLE    auth_code                           OWNER TO iam_owner;
ALTER TABLE    refresh_token                       OWNER TO iam_owner;
ALTER TABLE    recovery_code                       OWNER TO iam_owner;
ALTER TABLE    revoked_token                       OWNER TO iam_owner;
ALTER FUNCTION iam_purge_expired(TIMESTAMPTZ)      OWNER TO iam_owner;
