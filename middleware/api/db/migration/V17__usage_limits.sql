-- =============================================================================
-- MedImage-Trust : limites d'usage par compte et quotas d'import. Après V16__security_alerts.sql.
-- PostgreSQL 18. Voir middleware/api/docs/limites.md.
--
--   1. usage_counter  : requêtes d'un compte par famille d'opérations, dans la minute en cours ;
--   2. import_usage   : fichiers et octets importés dans la journée (UTC), par compte et par établissement ;
--   3. tenant_policy  : quotas de l'établissement, bornés ; NULL : valeur par défaut de l'application ;
--   4. fonctions : seules écritures possibles. Chaque compteur est lu et écrit sous verrou de ligne : deux
--      requêtes simultanées ne passent jamais ensemble au-dessus d'une limite, quelle que soit l'instance.
--
-- Limites et quotas par défaut : common.limit.UsagePolicy (core), passés en paramètres.
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regprocedure('public.security_watch_sweep(interval,timestamptz)') IS NULL THEN
    RAISE EXCEPTION 'V17__usage_limits : V16__security_alerts.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1 et 2. Une ligne par compte et par famille ; une ligne par titulaire de quota. Aucune ne s'accumule : la
--    fenêtre ou la journée suivante réutilise la même ligne.
-- ---------------------------------------------------------------------------
CREATE TABLE usage_counter (
  tenant_id     UUID        NOT NULL REFERENCES tenant (id),
  subject       UUID        NOT NULL,
  family        TEXT        NOT NULL CHECK (family IN ('lecture', 'import', 'emission', 'controle', 'admin', 'quota')),
  window_start  TIMESTAMPTZ NOT NULL,
  used          INTEGER     NOT NULL DEFAULT 0 CHECK (used >= 0),
  refused_since TIMESTAMPTZ NOT NULL,
  refused       INTEGER     NOT NULL DEFAULT 0 CHECK (refused >= 0),
  PRIMARY KEY (tenant_id, subject, family)
);
COMMENT ON TABLE usage_counter IS
  'Requêtes acceptées d''un compte dans la fenêtre en cours, et refus récents. Famille « quota » : refus d''un quota d''import seulement.';

CREATE TABLE import_usage (
  tenant_id UUID    NOT NULL REFERENCES tenant (id),
  holder    UUID    NOT NULL,                       -- compte, ou tenant_id pour l'établissement entier
  day       DATE    NOT NULL,                       -- UTC
  files     INTEGER NOT NULL DEFAULT 0 CHECK (files >= 0),
  bytes     BIGINT  NOT NULL DEFAULT 0 CHECK (bytes >= 0),
  PRIMARY KEY (tenant_id, holder)
);
COMMENT ON TABLE import_usage IS
  'Imports de la journée, comptés avant la lecture du fichier : un fichier ensuite refusé compte aussi.';

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['usage_counter', 'import_usage'] LOOP
    EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON %I USING (tenant_id = public.medimage_current_tenant()) '
                   'WITH CHECK (tenant_id = public.medimage_current_tenant())', t || '_tenant', t);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- 3. Quotas de l'établissement. Bornes : jamais zéro (un import de taille maximale reste possible), jamais sans limite.
-- ---------------------------------------------------------------------------
ALTER TABLE tenant_policy
  ADD COLUMN import_files_account INTEGER CONSTRAINT tenant_policy_files_account CHECK (import_files_account BETWEEN 1 AND 2000),
  ADD COLUMN import_files_tenant  INTEGER CONSTRAINT tenant_policy_files_tenant  CHECK (import_files_tenant BETWEEN 1 AND 20000),
  ADD COLUMN import_mib_account   INTEGER CONSTRAINT tenant_policy_mib_account   CHECK (import_mib_account BETWEEN 80 AND 20480),
  ADD COLUMN import_mib_tenant    INTEGER CONSTRAINT tenant_policy_mib_tenant    CHECK (import_mib_tenant BETWEEN 80 AND 204800);
COMMENT ON COLUMN tenant_policy.import_files_account IS 'Fichiers importés par jour et par compte ; NULL : défaut de l''application.';
COMMENT ON COLUMN tenant_policy.import_files_tenant  IS 'Fichiers importés par jour dans l''établissement ; NULL : défaut de l''application.';
COMMENT ON COLUMN tenant_policy.import_mib_account   IS 'Volume importé par jour et par compte, en Mio ; NULL : défaut de l''application.';
COMMENT ON COLUMN tenant_policy.import_mib_tenant    IS 'Volume importé par jour dans l''établissement, en Mio ; NULL : défaut de l''application.';

-- Même règle que tenant_policy_set (V14) : liste fermée, valeur inchangée sans effet, événement et alerte A5 dans
-- la même transaction. p_default : valeur en vigueur tant que l'établissement n'a rien choisi.
CREATE FUNCTION tenant_quota_set(p_key TEXT, p_value INTEGER, p_default INTEGER, p_actor TEXT, p_corr TEXT) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant UUID := public.medimage_current_tenant();
  p        public.tenant_policy%ROWTYPE;
  v_old    INTEGER;
BEGIN
  IF v_tenant IS NULL OR p_key IS NULL OR p_value IS NULL OR p_default IS NULL
     OR p_key NOT IN ('import_files_account', 'import_files_tenant', 'import_mib_account', 'import_mib_tenant') THEN
    RAISE EXCEPTION 'tenant_quota_set : quota inconnu ou valeur absente' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.tenant_policy (tenant_id, degraded_emission_allowed) VALUES (v_tenant, false)
    ON CONFLICT (tenant_id) DO NOTHING;
  SELECT * INTO STRICT p FROM public.tenant_policy t WHERE t.tenant_id = v_tenant FOR UPDATE;
  v_old := coalesce(CASE p_key WHEN 'import_files_account' THEN p.import_files_account
                               WHEN 'import_files_tenant'  THEN p.import_files_tenant
                               WHEN 'import_mib_account'   THEN p.import_mib_account
                               ELSE p.import_mib_tenant END, p_default);
  IF v_old = p_value THEN
    RETURN false;
  END IF;
  UPDATE public.tenant_policy t
     SET import_files_account = CASE WHEN p_key = 'import_files_account' THEN p_value ELSE t.import_files_account END,
         import_files_tenant  = CASE WHEN p_key = 'import_files_tenant'  THEN p_value ELSE t.import_files_tenant END,
         import_mib_account   = CASE WHEN p_key = 'import_mib_account'   THEN p_value ELSE t.import_mib_account END,
         import_mib_tenant    = CASE WHEN p_key = 'import_mib_tenant'    THEN p_value ELSE t.import_mib_tenant END,
         updated_at = now()
   WHERE t.tenant_id = v_tenant;
  PERFORM public.audit_append(v_tenant, 'ROLE_CHANGE', p_actor, 'policy_' || p_key || '_' || p_value, 'SUCCESS', p_corr);
  PERFORM public.audit_append(v_tenant, 'ALERT_RAISED', 'system', 'A5', 'SUCCESS', p_corr);
  RETURN true;
END
$$;

-- ---------------------------------------------------------------------------
-- 4a. Refus d'une limite : compté ; à partir de p_alert_after refus en p_alert_window, une alerte par compte, par
--     famille et par fenêtre. Interne ; la ligne du compteur est déjà verrouillée par l'appelant.
-- ---------------------------------------------------------------------------
CREATE FUNCTION usage_refused(p_tenant UUID, p_subject UUID, p_family TEXT, p_detail TEXT, p_alert_after INTEGER,
                              p_alert_window INTERVAL, p_cap INTEGER, p_corr TEXT, p_now TIMESTAMPTZ) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_refused INTEGER;
BEGIN
  UPDATE public.usage_counter u
     SET refused       = CASE WHEN u.refused_since <= p_now - p_alert_window THEN 1 ELSE least(u.refused, 1000000) + 1 END,
         refused_since = CASE WHEN u.refused_since <= p_now - p_alert_window THEN p_now ELSE u.refused_since END
   WHERE u.tenant_id = p_tenant AND u.subject = p_subject AND u.family = p_family
  RETURNING u.refused INTO STRICT v_refused;
  IF v_refused >= p_alert_after THEN
    PERFORM public.security_alert_raise(p_tenant, 'LIMIT_EXCEEDED',
      sha256(convert_to(p_subject::text || '.' || p_family, 'UTF8')), p_subject::text || '.' || p_detail, v_refused,
      p_alert_window, p_cap, p_corr, p_now);
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 4b. Une requête de ce compte. Rend 0 si elle est acceptée, sinon les secondes à attendre.
--     p_emission : émission clinique ; le premier refus lève déjà EMISSION_LIMITED, jamais regroupée avec d'autres.
-- ---------------------------------------------------------------------------
CREATE FUNCTION usage_take(p_subject UUID, p_family TEXT, p_limit INTEGER, p_window INTERVAL, p_emission BOOLEAN,
                           p_alert_after INTEGER, p_alert_window INTERVAL, p_cap INTEGER, p_corr TEXT, p_now TIMESTAMPTZ)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant UUID := public.medimage_current_tenant();
  u        public.usage_counter%ROWTYPE;
BEGIN
  IF v_tenant IS NULL OR p_subject IS NULL OR p_family IS NULL OR p_family = 'quota' OR p_limit IS NULL OR p_limit < 1
     OR p_window IS NULL OR p_emission IS NULL OR p_now IS NULL THEN
    RAISE EXCEPTION 'usage_take : valeur invalide' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.usage_counter (tenant_id, subject, family, window_start, refused_since)
    VALUES (v_tenant, p_subject, p_family, p_now, p_now) ON CONFLICT DO NOTHING;
  SELECT * INTO STRICT u FROM public.usage_counter c
   WHERE c.tenant_id = v_tenant AND c.subject = p_subject AND c.family = p_family FOR UPDATE;
  IF u.window_start <= p_now - p_window THEN
    u.window_start := p_now;
    u.used := 0;
  END IF;
  IF u.used < p_limit THEN
    UPDATE public.usage_counter c SET window_start = u.window_start, used = u.used + 1
     WHERE c.tenant_id = v_tenant AND c.subject = p_subject AND c.family = p_family;
    RETURN 0;
  END IF;
  IF NOT p_emission THEN
    PERFORM public.usage_refused(v_tenant, p_subject, p_family, p_family, p_alert_after, p_alert_window, p_cap, p_corr, p_now);
  ELSE
    PERFORM public.security_alert_raise(v_tenant, 'EMISSION_LIMITED', sha256(convert_to(p_subject::text, 'UTF8')),
                                        p_subject::text, 1, p_alert_window, NULL, p_corr, p_now);
  END IF;
  RETURN greatest(1, ceil(extract(epoch FROM u.window_start + p_window - p_now))::integer);
END
$$;

-- ---------------------------------------------------------------------------
-- 4c. Réserve un import dans les quotas de la journée, avant la lecture du fichier. Rend 0 si les quatre quotas le
--     permettent ; sinon rien n'est compté, et le résultat donne les secondes jusqu'à minuit UTC.
--     Ordre des verrous : compte, puis établissement.
-- ---------------------------------------------------------------------------
CREATE FUNCTION import_take(p_subject UUID, p_bytes BIGINT, p_files_account INTEGER, p_files_tenant INTEGER,
                            p_mib_account INTEGER, p_mib_tenant INTEGER, p_alert_after INTEGER, p_alert_window INTERVAL,
                            p_cap INTEGER, p_corr TEXT, p_now TIMESTAMPTZ) RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant UUID := public.medimage_current_tenant();
  v_day    DATE := (p_now AT TIME ZONE 'UTC')::date;
  p        public.tenant_policy%ROWTYPE;
  mine     public.import_usage%ROWTYPE;
  site     public.import_usage%ROWTYPE;
  v_detail TEXT;
BEGIN
  IF v_tenant IS NULL OR p_subject IS NULL OR p_subject = v_tenant OR p_bytes IS NULL OR p_bytes < 1
     OR p_files_account IS NULL OR p_files_tenant IS NULL OR p_mib_account IS NULL OR p_mib_tenant IS NULL
     OR p_now IS NULL THEN
    RAISE EXCEPTION 'import_take : valeur invalide' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO p FROM public.tenant_policy t WHERE t.tenant_id = v_tenant;
  INSERT INTO public.import_usage (tenant_id, holder, day) VALUES (v_tenant, p_subject, v_day) ON CONFLICT DO NOTHING;
  SELECT * INTO STRICT mine FROM public.import_usage i WHERE i.tenant_id = v_tenant AND i.holder = p_subject FOR UPDATE;
  INSERT INTO public.import_usage (tenant_id, holder, day) VALUES (v_tenant, v_tenant, v_day) ON CONFLICT DO NOTHING;
  SELECT * INTO STRICT site FROM public.import_usage i WHERE i.tenant_id = v_tenant AND i.holder = v_tenant FOR UPDATE;
  IF mine.day < v_day THEN
    mine.files := 0;
    mine.bytes := 0;
  END IF;
  IF site.day < v_day THEN
    site.files := 0;
    site.bytes := 0;
  END IF;
  v_detail := CASE
    WHEN mine.files >= coalesce(p.import_files_account, p_files_account)
      OR mine.bytes + p_bytes > coalesce(p.import_mib_account, p_mib_account)::bigint * 1048576 THEN 'quota_cpt'
    WHEN site.files >= coalesce(p.import_files_tenant, p_files_tenant)
      OR site.bytes + p_bytes > coalesce(p.import_mib_tenant, p_mib_tenant)::bigint * 1048576 THEN 'quota_etab'
  END;
  IF v_detail IS NOT NULL THEN
    INSERT INTO public.usage_counter (tenant_id, subject, family, window_start, refused_since)
      VALUES (v_tenant, p_subject, 'quota', p_now, p_now) ON CONFLICT DO NOTHING;
    PERFORM public.usage_refused(v_tenant, p_subject, 'quota', v_detail, p_alert_after, p_alert_window, p_cap, p_corr, p_now);
    RETURN greatest(1, ceil(extract(epoch FROM ((v_day + 1)::timestamp AT TIME ZONE 'UTC') - p_now))::integer);
  END IF;
  UPDATE public.import_usage i SET day = greatest(i.day, v_day), files = mine.files + 1, bytes = mine.bytes + p_bytes
   WHERE i.tenant_id = v_tenant AND i.holder = p_subject;
  UPDATE public.import_usage i SET day = greatest(i.day, v_day), files = site.files + 1, bytes = site.bytes + p_bytes
   WHERE i.tenant_id = v_tenant AND i.holder = v_tenant;
  RETURN 0;
END
$$;

-- ---------------------------------------------------------------------------
-- 5. Droits et propriété. iam compte les opérations d'administration des comptes dans la même table.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION
  tenant_quota_set(TEXT, INTEGER, INTEGER, TEXT, TEXT),
  usage_refused(UUID, UUID, TEXT, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ),
  usage_take(UUID, TEXT, INTEGER, INTERVAL, BOOLEAN, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ),
  import_take(UUID, BIGINT, INTEGER, INTEGER, INTEGER, INTEGER, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_quota_set(TEXT, INTEGER, INTEGER, TEXT, TEXT) TO api_app;
GRANT EXECUTE ON FUNCTION usage_take(UUID, TEXT, INTEGER, INTERVAL, BOOLEAN, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ)
  TO api_app, iam_app;
GRANT EXECUTE ON FUNCTION import_take(UUID, BIGINT, INTEGER, INTEGER, INTEGER, INTEGER, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ)
  TO api_app;

ALTER TABLE usage_counter OWNER TO api_owner;
ALTER TABLE import_usage  OWNER TO api_owner;
ALTER FUNCTION tenant_quota_set(TEXT, INTEGER, INTEGER, TEXT, TEXT) OWNER TO api_owner;
ALTER FUNCTION usage_refused(UUID, UUID, TEXT, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION usage_take(UUID, TEXT, INTEGER, INTERVAL, BOOLEAN, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION import_take(UUID, BIGINT, INTEGER, INTEGER, INTEGER, INTEGER, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ) OWNER TO api_owner;
