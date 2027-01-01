-- =============================================================================
-- MedImage-Trust : iam multi-tenant (un tenant = un établissement). Après
-- V4__iam_stateless.sql ET api/db/migration/V2__audit_log_multi_tenant.sql (qui crée
-- le registre tenant, la plateforme, le tenant par défaut et
-- medimage_current_tenant()). PostgreSQL 18. Voir middleware/iam/docs/iam.md
-- (« Multi-tenant ») et middleware/README.md.
--
-- Migration Flyway (configuration commune : middleware/db/flyway.conf), appliquée par le
-- déploiement avec le rôle propriétaire des migrations (scripts/prod/activate.sh), jamais
-- à la main. Transaction : celle de Flyway (group=true : toutes les migrations d'un
-- déploiement ensemble). Une migration publiée sur main ne change plus jamais.
--
-- 1. tenant_id non nul sur account, recovery_code, revoked_token et
--    login_throttle. Les lignes existantes reçoivent le tenant par défaut
--    (comptes, codes de secours, révocations : le « tid par défaut » de la
--    phase 2 devient ce vrai tenant) ; les compteurs de ralentissement vont à la
--    plateforme (UUID nul) : un compteur par adresse vaut pour tous les tenants,
--    et un identifiant inconnu peut viser un tenant inexistant.
-- 2. L'identifiant de connexion est unique PAR tenant : UNIQUE (tenant_id, login).
--    Aucun compte dans la plateforme (CHECK). Un code de secours est du tenant de
--    son compte (clé étrangère composée).
-- 3. revoked_token : clé (tenant_id, jti) ; une révocation ou une famille
--    révoquée dans un tenant n'a aucun effet dans un autre.
-- 4. Sécurité au niveau des lignes ENABLE + FORCE sur les quatre tables :
--    tenant_id = medimage_current_tenant(). Sans tenant de session, aucune ligne.
--    Aucun rôle d'iam n'a BYPASSRLS.
-- 5. iam_purge_expired parcourt les tenants (réglage local à chacun) et rétablit
--    le tenant de session de l'appelant.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.account') IS NULL OR to_regclass('public.login_throttle') IS NULL THEN
    RAISE EXCEPTION 'V5__iam_multi_tenant : V3__iam.sql ou V4__iam_stateless.sql absente'
      USING ERRCODE = '55000';
  END IF;
  IF to_regclass('public.tenant') IS NULL OR to_regprocedure('public.medimage_current_tenant()') IS NULL
     OR NOT EXISTS (SELECT 1 FROM public.tenant WHERE legacy_default) THEN
    RAISE EXCEPTION 'V5__iam_multi_tenant : api/db/migration/V2__audit_log_multi_tenant.sql absente'
      USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'public.account'::regclass AND attname = 'tenant_id') THEN
    RAISE EXCEPTION 'V5__iam_multi_tenant : déjà appliquée' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Colonnes tenant_id (valeur par défaut le temps de la migration, puis retirée).
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  d UUID := (SELECT id FROM public.tenant WHERE legacy_default);
BEGIN
  EXECUTE format('ALTER TABLE public.account       ADD COLUMN tenant_id UUID NOT NULL DEFAULT %L', d);
  EXECUTE format('ALTER TABLE public.recovery_code ADD COLUMN tenant_id UUID NOT NULL DEFAULT %L', d);
  EXECUTE format('ALTER TABLE public.revoked_token ADD COLUMN tenant_id UUID NOT NULL DEFAULT %L', d);
END
$$;
ALTER TABLE login_throttle ADD COLUMN tenant_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000';

ALTER TABLE account        ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE recovery_code  ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE revoked_token  ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE login_throttle ALTER COLUMN tenant_id DROP DEFAULT;

-- ---------------------------------------------------------------------------
-- 2. Comptes : identifiant unique par tenant ; jamais dans la plateforme.
-- ---------------------------------------------------------------------------
ALTER TABLE account DROP CONSTRAINT account_login_key;
ALTER TABLE account ADD CONSTRAINT account_tenant_login_key UNIQUE (tenant_id, login);
ALTER TABLE account ADD CONSTRAINT account_tenant_id_key UNIQUE (tenant_id, id);
ALTER TABLE account ADD CONSTRAINT account_not_platform CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000');
ALTER TABLE account ADD CONSTRAINT account_tenant_fk FOREIGN KEY (tenant_id) REFERENCES tenant (id);

ALTER TABLE recovery_code DROP CONSTRAINT recovery_code_account_id_fkey;
ALTER TABLE recovery_code ADD CONSTRAINT recovery_code_account_fk
  FOREIGN KEY (tenant_id, account_id) REFERENCES account (tenant_id, id);

-- ---------------------------------------------------------------------------
-- 3. Révocations et compteurs : clés par tenant.
-- ---------------------------------------------------------------------------
ALTER TABLE revoked_token DROP CONSTRAINT revoked_token_pkey;
ALTER TABLE revoked_token ADD PRIMARY KEY (tenant_id, jti);
ALTER TABLE revoked_token ADD CONSTRAINT revoked_token_tenant_fk FOREIGN KEY (tenant_id) REFERENCES tenant (id);

ALTER TABLE login_throttle DROP CONSTRAINT login_throttle_pkey;
ALTER TABLE login_throttle ADD PRIMARY KEY (tenant_id, key_hash);
ALTER TABLE login_throttle ADD CONSTRAINT login_throttle_tenant_fk FOREIGN KEY (tenant_id) REFERENCES tenant (id);

COMMENT ON TABLE revoked_token IS
  'Liste partagée par iam et api, par tenant : jti révoqués, jti consommés (usage unique), familles révoquées (fam). '
  'Clé (tenant_id, jti) : une révocation dans un tenant est sans effet dans un autre.';
COMMENT ON TABLE login_throttle IS
  'Ralentissement des connexions par adresse IP et par identifiant inconnu (tenant plateforme). '
  'key_hash = HMAC-SHA256(clé secrète d''iam, "<portée>:<valeur>") : aucune adresse ni identifiant en clair.';

-- ---------------------------------------------------------------------------
-- 4. Sécurité au niveau des lignes : ENABLE + FORCE (le propriétaire aussi).
-- ---------------------------------------------------------------------------
ALTER TABLE account        ENABLE ROW LEVEL SECURITY;
ALTER TABLE account        FORCE  ROW LEVEL SECURITY;
ALTER TABLE recovery_code  ENABLE ROW LEVEL SECURITY;
ALTER TABLE recovery_code  FORCE  ROW LEVEL SECURITY;
ALTER TABLE revoked_token  ENABLE ROW LEVEL SECURITY;
ALTER TABLE revoked_token  FORCE  ROW LEVEL SECURITY;
ALTER TABLE login_throttle ENABLE ROW LEVEL SECURITY;
ALTER TABLE login_throttle FORCE  ROW LEVEL SECURITY;

CREATE POLICY account_tenant ON account
  USING (tenant_id = medimage_current_tenant()) WITH CHECK (tenant_id = medimage_current_tenant());
CREATE POLICY recovery_code_tenant ON recovery_code
  USING (tenant_id = medimage_current_tenant()) WITH CHECK (tenant_id = medimage_current_tenant());
CREATE POLICY revoked_token_tenant ON revoked_token
  USING (tenant_id = medimage_current_tenant()) WITH CHECK (tenant_id = medimage_current_tenant());
CREATE POLICY login_throttle_tenant ON login_throttle
  USING (tenant_id = medimage_current_tenant()) WITH CHECK (tenant_id = medimage_current_tenant());

-- ---------------------------------------------------------------------------
-- 5. Purge : chaque tenant à son tour (réglage local), puis le tenant de session
--    de l'appelant est rétabli. SECURITY DEFINER (iam_owner, soumis à FORCE).
--    Même signature : droits inchangés.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION iam_purge_expired(p_now TIMESTAMPTZ DEFAULT now()) RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  previous TEXT := current_setting('medimage.tenant_id', true);
  t        UUID;
  n        BIGINT := 0;
  k        BIGINT;
BEGIN
  IF p_now IS NULL OR p_now > now() + interval '1 minute' THEN
    RAISE EXCEPTION 'iam_purge_expired : instant invalide' USING ERRCODE = '22023';
  END IF;
  FOR t IN SELECT id FROM public.tenant ORDER BY id LOOP
    PERFORM set_config('medimage.tenant_id', t::text, true);
    DELETE FROM public.revoked_token WHERE expires_at < p_now - interval '1 minute';
    GET DIAGNOSTICS k = ROW_COUNT; n := n + k;
    DELETE FROM public.login_throttle
     WHERE coalesce(greatest(window_start + interval '5 minutes', locked_until), '-infinity')
           < p_now - interval '1 hour';
    GET DIAGNOSTICS k = ROW_COUNT; n := n + k;
  END LOOP;
  PERFORM set_config('medimage.tenant_id', coalesce(previous, ''), true);
  RETURN n;
END
$$;

-- ---------------------------------------------------------------------------
-- Droits sur le registre : iam lit les tenants (connexion : tenant connu et
-- actif) ; l'outil d'administration crée un tenant et change son nom ou son
-- statut, jamais son identifiant ni les marques de migration. api n'en a pas
-- besoin (le tenant vient du tid du jeton vérifié).
-- ---------------------------------------------------------------------------
GRANT SELECT ON tenant TO iam_app, iam_admin, iam_owner;
GRANT INSERT (id, name, status) ON tenant TO iam_admin;
GRANT UPDATE (name, status) ON tenant TO iam_admin;
GRANT REFERENCES ON tenant TO iam_owner;

ALTER FUNCTION iam_purge_expired(TIMESTAMPTZ) OWNER TO iam_owner;
