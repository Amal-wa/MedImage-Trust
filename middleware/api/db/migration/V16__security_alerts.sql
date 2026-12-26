-- =============================================================================
-- MedImage-Trust : alertes sur les comptes, et journal protégé contre l'inondation.
-- Après V15__api_platform_key_orphans_exports.sql. PostgreSQL 18.
-- Voir middleware/iam/docs/iam.md (« Alertes sur les comptes ») et middleware/api/docs/schema.md.
--
--   1. security_counter      : dernières connexions refusées, par compte et par origine ;
--   2. security_alert        : une ligne par alerte de ces règles, avec son compteur ;
--   3. audit_refusal_budget  : refus écrits un par un au journal, bornés par fenêtre ;
--   4. fonctions : seules écritures possibles sur ces tables ;
--   5. un type d'audit de plus ;
--   6. un index du journal : A2, A3 et A4 se comptent dans le journal lui-même.
--
-- Aucun seuil ici : ils viennent de l'appelant, qui les lit dans common.audit.AlertPolicy (core).
-- Aucune adresse, aucun identifiant saisi : clés HMAC-SHA256 calculées par iam.
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regprocedure('public.orphan_files(uuid[])') IS NULL THEN
    RAISE EXCEPTION 'V16__security_alerts : V15__api_platform_key_orphans_exports.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Refus récents. Fenêtre glissante exacte : les dates des derniers refus, en nombre borné.
--    ACCOUNT : un identifiant dans un établissement. ORIGIN : une origine ; targets donne les comptes essayés,
--    un par case, avec la date du dernier essai. ORIGIN_ALL (plateforme) : la même origine, tous établissements.
-- ---------------------------------------------------------------------------
CREATE TABLE security_counter (
  tenant_id UUID          NOT NULL REFERENCES tenant (id),
  scope     TEXT          NOT NULL CHECK (scope IN ('ACCOUNT', 'ORIGIN', 'ORIGIN_ALL')),
  key_hash  BYTEA         NOT NULL CHECK (length(key_hash) = 32),
  times     TIMESTAMPTZ[] NOT NULL DEFAULT '{}' CHECK (cardinality(times) <= 64),
  targets   BYTEA[]       NOT NULL DEFAULT '{}' CHECK (cardinality(targets) IN (0, cardinality(times))),
  last_at   TIMESTAMPTZ   NOT NULL,
  PRIMARY KEY (tenant_id, scope, key_hash)
);
COMMENT ON TABLE security_counter IS
  'Connexions refusées récentes, par compte et par origine. Clés HMAC-SHA256 : ni adresse ni identifiant. Purgée après une heure sans refus.';

-- ---------------------------------------------------------------------------
-- 2. Alertes. L'alerte elle-même est l'entrée seq du journal, en ajout seul ; ici, son compteur vivant.
-- ---------------------------------------------------------------------------
CREATE TABLE security_alert (
  tenant_id   UUID        NOT NULL REFERENCES tenant (id),
  seq         BIGINT      NOT NULL,
  rule        TEXT        NOT NULL CHECK (rule IN ('A1', 'A1B', 'A2', 'A3', 'A4', 'A5', 'ORIGIN_FAILURES', 'SUCCESS_AFTER_FAILURES',
                                                   'LIMIT_EXCEEDED', 'EMISSION_LIMITED')),
  case_hash   BYTEA       NOT NULL CHECK (length(case_hash) = 32),
  raised_at   TIMESTAMPTZ NOT NULL,
  last_at     TIMESTAMPTZ NOT NULL,
  occurrences INTEGER     NOT NULL CHECK (occurrences > 0),
  PRIMARY KEY (tenant_id, seq)
);
CREATE INDEX security_alert_case ON security_alert (tenant_id, rule, case_hash, raised_at DESC);
CREATE INDEX security_alert_recent ON security_alert (tenant_id, rule, raised_at DESC);
COMMENT ON TABLE security_alert IS
  'Compteur de chaque alerte sur les comptes et les limites : une par cas et par fenêtre, une ligne par entrée du journal.';

-- ---------------------------------------------------------------------------
-- 3. Refus écrits un par un : nombre borné par fenêtre, par auteur et par chaîne. Au-delà, ils sont comptés
--    (skipped), puis résumés en une seule entrée.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_refusal_budget (
  tenant_id    UUID        NOT NULL REFERENCES tenant (id),
  key_hash     BYTEA       NOT NULL CHECK (length(key_hash) = 32),
  whole_chain  BOOLEAN     NOT NULL,
  window_start TIMESTAMPTZ NOT NULL,
  written      INTEGER     NOT NULL DEFAULT 0 CHECK (written >= 0),
  skipped      BIGINT      NOT NULL DEFAULT 0 CHECK (skipped >= 0),
  PRIMARY KEY (tenant_id, key_hash)
);
COMMENT ON TABLE audit_refusal_budget IS
  'Refus écrits au journal dans la fenêtre en cours, par auteur (whole_chain faux) et par chaîne ; skipped : refus à résumer.';

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['security_counter', 'security_alert', 'audit_refusal_budget'] LOOP
    EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON %I USING (tenant_id = public.medimage_current_tenant()) '
                   'WITH CHECK (tenant_id = public.medimage_current_tenant())', t || '_tenant', t);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- 4a. Lever une alerte : la première d'un cas dans la fenêtre s'écrit au journal, les suivantes font avancer
--     son compteur. Au-delà de p_cap cas par règle et par fenêtre, une seule alerte « autres » les compte tous
--     (p_cap NULL : jamais regroupée). Interne : l'appelant choisit la chaîne.
--     Ordre des verrous : lignes de compteur, puis chaîne de l'établissement, puis chaîne de la plateforme.
-- ---------------------------------------------------------------------------
CREATE FUNCTION security_alert_raise(p_tenant UUID, p_rule TEXT, p_case BYTEA, p_detail TEXT, p_count INTEGER,
                                     p_window INTERVAL, p_cap INTEGER, p_corr TEXT, p_now TIMESTAMPTZ) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  previous TEXT  := current_setting('medimage.tenant_id', true);
  v_case   BYTEA := p_case;
  v_detail TEXT  := p_detail;
  v_count  INTEGER := p_count;
  v_seq    BIGINT;
BEGIN
  IF p_tenant IS NULL OR p_rule IS NULL OR p_case IS NULL OR p_detail IS NULL OR p_count IS NULL OR p_window IS NULL
     OR p_corr IS NULL OR p_now IS NULL THEN
    RAISE EXCEPTION 'security_alert_raise : valeur absente' USING ERRCODE = '22023';
  END IF;
  PERFORM set_config('medimage.tenant_id', p_tenant::text, true);
  UPDATE public.security_alert a SET occurrences = a.occurrences + 1, last_at = greatest(a.last_at, p_now)
   WHERE a.tenant_id = p_tenant AND a.rule = p_rule AND a.case_hash = v_case AND a.raised_at > p_now - p_window;
  IF NOT FOUND THEN
    -- Une seule première alerte, même pour deux requêtes simultanées : relecture sous le verrou de la chaîne.
    PERFORM pg_advisory_xact_lock(hashtext('medimage.audit_log:' || p_tenant::text));
    IF p_cap IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM public.security_alert a
          WHERE a.tenant_id = p_tenant AND a.rule = p_rule AND a.case_hash = v_case AND a.raised_at > p_now - p_window)
       AND (SELECT count(*) FROM public.security_alert a
             WHERE a.tenant_id = p_tenant AND a.rule = p_rule AND a.raised_at > p_now - p_window) >= p_cap THEN
      v_case   := sha256('autres'::bytea);
      v_detail := 'autres';
      v_count  := 1;
    END IF;
    UPDATE public.security_alert a SET occurrences = a.occurrences + 1, last_at = greatest(a.last_at, p_now)
     WHERE a.tenant_id = p_tenant AND a.rule = p_rule AND a.case_hash = v_case AND a.raised_at > p_now - p_window;
    IF NOT FOUND THEN
      PERFORM public.audit_append(p_tenant, 'ALERT_RAISED', 'system', p_rule || ':' || v_detail, 'SUCCESS', p_corr);
      SELECT max(l.seq) INTO STRICT v_seq FROM public.audit_log l WHERE l.tenant_id = p_tenant;
      INSERT INTO public.security_alert (tenant_id, seq, rule, case_hash, raised_at, last_at, occurrences)
        VALUES (p_tenant, v_seq, p_rule, v_case, p_now, p_now, greatest(v_count, 1));
    END IF;
  END IF;
  PERFORM set_config('medimage.tenant_id', coalesce(previous, ''), true);
END
$$;

-- 4b. Alerte dans la chaîne du tenant de la session : changement d'un compte, limite dépassée.
CREATE FUNCTION security_alert(p_rule TEXT, p_case TEXT, p_detail TEXT, p_count INTEGER, p_window INTERVAL, p_cap INTEGER,
                               p_corr TEXT, p_now TIMESTAMPTZ) RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT public.security_alert_raise(public.medimage_current_tenant(), p_rule, sha256(convert_to(p_case, 'UTF8')), p_detail,
                                     p_count, p_window, p_cap, p_corr, p_now)
$$;

-- ---------------------------------------------------------------------------
-- 4c. Place au journal pour un refus : vrai, il s'écrit ; faux, il est seulement compté. p_key : son auteur
--     (compte ou origine), NULL s'il est anonyme. Interne.
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_refusal_take(p_tenant UUID, p_key BYTEA, p_author_cap INTEGER, p_chain_cap INTEGER,
                                   p_window INTERVAL, p_now TIMESTAMPTZ) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  previous TEXT    := current_setting('medimage.tenant_id', true);
  v_chain  BYTEA   := sha256(convert_to('chaine:' || p_tenant::text, 'UTF8'));
  v_author INTEGER := 0;
  v_total  INTEGER;
BEGIN
  IF p_tenant IS NULL OR p_author_cap IS NULL OR p_chain_cap IS NULL OR p_window IS NULL OR p_now IS NULL THEN
    RAISE EXCEPTION 'audit_refusal_take : valeur absente' USING ERRCODE = '22023';
  END IF;
  PERFORM set_config('medimage.tenant_id', p_tenant::text, true);
  IF p_key IS NOT NULL THEN
    INSERT INTO public.audit_refusal_budget AS b (tenant_id, key_hash, whole_chain, window_start, written)
      VALUES (p_tenant, p_key, false, p_now, 1)
      ON CONFLICT (tenant_id, key_hash) DO UPDATE
        SET window_start = CASE WHEN b.window_start <= p_now - p_window THEN p_now ELSE b.window_start END,
            written      = CASE WHEN b.window_start <= p_now - p_window THEN 1 ELSE least(b.written, p_author_cap) + 1 END
      RETURNING b.written INTO v_author;
  END IF;
  INSERT INTO public.audit_refusal_budget AS b (tenant_id, key_hash, whole_chain, window_start, written, skipped)
    VALUES (p_tenant, v_chain, true, p_now, CASE WHEN v_author > p_author_cap THEN 0 ELSE 1 END,
            CASE WHEN v_author > p_author_cap THEN 1 ELSE 0 END)
    ON CONFLICT (tenant_id, key_hash) DO UPDATE
      SET window_start = CASE WHEN b.window_start <= p_now - p_window THEN p_now ELSE b.window_start END,
          written      = CASE WHEN b.window_start <= p_now - p_window THEN 0 ELSE least(b.written, p_chain_cap) END
                         + CASE WHEN v_author > p_author_cap THEN 0 ELSE 1 END,
          skipped      = b.skipped + CASE WHEN v_author > p_author_cap
                                            OR (b.window_start > p_now - p_window AND b.written >= p_chain_cap) THEN 1 ELSE 0 END
    RETURNING b.written INTO v_total;
  PERFORM set_config('medimage.tenant_id', coalesce(previous, ''), true);
  RETURN v_author <= p_author_cap AND v_total <= p_chain_cap;
END
$$;

-- 4d. Même contrôle pour la chaîne du tenant de la session. p_actor : compte connu, ou NULL.
CREATE FUNCTION audit_refusal_allowed(p_actor TEXT, p_author_cap INTEGER, p_chain_cap INTEGER, p_window INTERVAL,
                                      p_now TIMESTAMPTZ) RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT public.audit_refusal_take(public.medimage_current_tenant(), sha256(convert_to('acteur:' || p_actor, 'UTF8')),
                                   p_author_cap, p_chain_cap, p_window, p_now)
$$;

-- ---------------------------------------------------------------------------
-- 4e. Inscrit un refus dans un compteur et rend le nombre de refus (ACCOUNT) ou de comptes différents
--     (ORIGIN, ORIGIN_ALL) des p_window dernières minutes. p_keep : dates gardées au plus. Interne.
-- ---------------------------------------------------------------------------
CREATE FUNCTION security_counter_hit(p_tenant UUID, p_scope TEXT, p_key BYTEA, p_target BYTEA, p_keep INTEGER,
                                     p_window INTERVAL, p_now TIMESTAMPTZ) RETURNS TIMESTAMPTZ[]
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  c public.security_counter%ROWTYPE;
BEGIN
  PERFORM set_config('medimage.tenant_id', p_tenant::text, true);
  INSERT INTO public.security_counter (tenant_id, scope, key_hash, last_at) VALUES (p_tenant, p_scope, p_key, p_now)
    ON CONFLICT DO NOTHING;
  SELECT * INTO STRICT c FROM public.security_counter s
   WHERE s.tenant_id = p_tenant AND s.scope = p_scope AND s.key_hash = p_key FOR UPDATE;
  -- Dates encore dans la fenêtre, sans l'ancienne date du même compte, puis celle-ci ; les plus récentes seulement.
  SELECT coalesce(array_agg(x.at ORDER BY x.at DESC, x.n), '{}'), coalesce(array_agg(x.target ORDER BY x.at DESC, x.n), '{}')
    INTO c.times, c.targets
    FROM (SELECT p_now AS at, p_target AS target, 0::bigint AS n
          UNION ALL
          (SELECT u.at, u.target, u.n FROM unnest(c.times, c.targets) WITH ORDINALITY AS u(at, target, n)
            WHERE u.at > p_now - p_window AND (p_target IS NULL OR u.target IS DISTINCT FROM p_target)
            ORDER BY u.at DESC, u.n LIMIT p_keep - 1)) x;
  UPDATE public.security_counter s
     SET times = c.times, targets = CASE WHEN p_target IS NULL THEN '{}'::bytea[] ELSE c.targets END, last_at = p_now
   WHERE s.tenant_id = p_tenant AND s.scope = p_scope AND s.key_hash = p_key;
  RETURN c.times;
END
$$;

-- ---------------------------------------------------------------------------
-- 4f. Connexion refusée. Le même travail pour toute cause de refus : établissement ou compte inconnu, mot de
--     passe ou second facteur faux. Établissement inconnu, absent ou suspendu : chaîne de la plateforme.
--     p_counted faux (origine déjà ralentie, aucun compte cherché) : place au journal seulement.
--     Rend vrai si le refus s'écrit un par un au journal.
-- ---------------------------------------------------------------------------
CREATE FUNCTION login_refused(p_declared UUID, p_account BYTEA, p_origin BYTEA, p_subject TEXT, p_origin_name TEXT,
                              p_counted BOOLEAN, p_failures INTEGER, p_failures_window INTERVAL, p_many INTEGER,
                              p_window INTERVAL, p_accounts INTEGER, p_cap INTEGER, p_author_cap INTEGER,
                              p_chain_cap INTEGER, p_audit_window INTERVAL, p_corr TEXT, p_now TIMESTAMPTZ) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  platform   CONSTANT UUID := '00000000-0000-0000-0000-000000000000';
  previous   TEXT := current_setting('medimage.tenant_id', true);
  v_tenant   UUID := coalesce((SELECT t.id FROM public.tenant t
                                WHERE t.id = p_declared AND t.status = 'active' AND t.id <> platform), platform);
  v_written  BOOLEAN;
  v_account  TIMESTAMPTZ[];
  v_origin   TIMESTAMPTZ[];
  v_all      TIMESTAMPTZ[];
  v_recent   INTEGER;
BEGIN
  IF p_account IS NULL OR p_origin IS NULL OR p_subject IS NULL OR p_origin_name IS NULL OR p_counted IS NULL
     OR p_now IS NULL THEN
    RAISE EXCEPTION 'login_refused : valeur absente' USING ERRCODE = '22023';
  END IF;
  v_written := public.audit_refusal_take(v_tenant, p_origin, p_author_cap, p_chain_cap, p_audit_window, p_now);
  IF p_counted THEN
    v_account := public.security_counter_hit(v_tenant, 'ACCOUNT', p_account, NULL, p_many, p_window, p_now);
    -- Une case de plus que le seuil : à la réussite, le compte lui-même ne compte pas parmi les autres.
    v_origin  := public.security_counter_hit(v_tenant, 'ORIGIN', p_origin, p_account, p_accounts + 1, p_window, p_now);
    -- Tous établissements : un établissement connu compte pour un, un inconnu compte par identifiant.
    v_all     := public.security_counter_hit(platform, 'ORIGIN_ALL', p_origin, CASE WHEN v_tenant = platform THEN p_account
                   ELSE sha256(convert_to('tenant:' || v_tenant::text, 'UTF8')) END, p_accounts + 1, p_window, p_now);
    SELECT count(*) INTO v_recent FROM unnest(v_account) AS u(at) WHERE u.at > p_now - p_failures_window;
    IF v_recent >= p_failures THEN
      PERFORM public.security_alert_raise(v_tenant, 'A1', p_account, p_subject, v_recent, p_window, p_cap, p_corr, p_now);
    END IF;
    IF cardinality(v_account) >= p_many THEN
      PERFORM public.security_alert_raise(v_tenant, 'A1B', p_account, p_subject, cardinality(v_account), p_window, p_cap,
                                          p_corr, p_now);
    END IF;
    IF v_tenant <> platform AND cardinality(v_origin) >= p_accounts THEN
      PERFORM public.security_alert_raise(v_tenant, 'ORIGIN_FAILURES', p_origin, p_origin_name, cardinality(v_origin),
                                          p_window, p_cap, p_corr, p_now);
    END IF;
    IF cardinality(v_all) >= p_accounts THEN
      PERFORM public.security_alert_raise(platform, 'ORIGIN_FAILURES', p_origin, p_origin_name, cardinality(v_all),
                                          p_window, p_cap, p_corr, p_now);
    END IF;
  END IF;
  PERFORM set_config('medimage.tenant_id', coalesce(previous, ''), true);
  RETURN v_written;
END
$$;

-- ---------------------------------------------------------------------------
-- 4g. Connexion réussie, dans le tenant de la session. Juste après une série de refus, sur ce compte ou depuis cette
--     origine sur d'autres comptes : alerte, jamais regroupée avec d'autres. Puis la série de ce compte repart de zéro.
-- ---------------------------------------------------------------------------
CREATE FUNCTION login_succeeded(p_account BYTEA, p_origin BYTEA, p_subject TEXT, p_failures INTEGER, p_accounts INTEGER,
                                p_window INTERVAL, p_corr TEXT, p_now TIMESTAMPTZ) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant  UUID := public.medimage_current_tenant();
  v_account public.security_counter%ROWTYPE;
  v_origin  public.security_counter%ROWTYPE;
  v_own     INTEGER;
  v_others  INTEGER;
BEGIN
  IF v_tenant IS NULL OR p_account IS NULL OR p_origin IS NULL OR p_subject IS NULL OR p_now IS NULL THEN
    RAISE EXCEPTION 'login_succeeded : valeur absente' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_account FROM public.security_counter s
   WHERE s.tenant_id = v_tenant AND s.scope = 'ACCOUNT' AND s.key_hash = p_account FOR UPDATE;
  SELECT * INTO v_origin FROM public.security_counter s
   WHERE s.tenant_id = v_tenant AND s.scope = 'ORIGIN' AND s.key_hash = p_origin FOR UPDATE;
  SELECT count(*) INTO v_own FROM unnest(v_account.times) AS u(at) WHERE u.at > p_now - p_window;
  SELECT count(*) INTO v_others FROM unnest(v_origin.times, v_origin.targets) AS u(at, target)
   WHERE u.at > p_now - p_window AND u.target <> p_account;
  UPDATE public.security_counter s SET times = '{}', targets = '{}'
   WHERE s.tenant_id = v_tenant AND s.scope = 'ACCOUNT' AND s.key_hash = p_account;
  -- Ce compte n'est plus un essai manqué de cette origine : une faute de frappe corrigée ne compte pas.
  UPDATE public.security_counter s
     SET (times, targets) = (SELECT coalesce(array_agg(u.at ORDER BY u.n), '{}'), coalesce(array_agg(u.target ORDER BY u.n), '{}')
                               FROM unnest(s.times, s.targets) WITH ORDINALITY AS u(at, target, n) WHERE u.target <> p_account)
   WHERE s.tenant_id = v_tenant AND s.scope = 'ORIGIN' AND s.key_hash = p_origin;
  IF v_own >= p_failures THEN
    PERFORM public.security_alert_raise(v_tenant, 'SUCCESS_AFTER_FAILURES', p_account, p_subject || '.cpt', v_own, p_window,
                                        NULL, p_corr, p_now);
  ELSIF v_others >= p_accounts THEN
    PERFORM public.security_alert_raise(v_tenant, 'SUCCESS_AFTER_FAILURES', p_account, p_subject || '.ori', v_others, p_window,
                                        NULL, p_corr, p_now);
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 4h. Entretien d'un tenant, dans sa propre transaction (minuterie d'iam) : résume en une entrée les refus non
--     écrits, retire les compteurs inactifs. Une ligne prise par une connexion en cours attend le passage suivant.
-- ---------------------------------------------------------------------------
CREATE FUNCTION security_watch_sweep(p_idle INTERVAL, p_now TIMESTAMPTZ) RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant  UUID := public.medimage_current_tenant();
  v_skipped BIGINT;
  n         BIGINT;
  k         BIGINT;
BEGIN
  IF v_tenant IS NULL OR p_idle IS NULL OR p_now IS NULL OR p_now > now() + interval '1 minute' THEN
    RAISE EXCEPTION 'security_watch_sweep : valeur invalide' USING ERRCODE = '22023';
  END IF;
  DELETE FROM public.security_counter s USING (
      SELECT x.scope, x.key_hash FROM public.security_counter x
       WHERE x.tenant_id = v_tenant AND x.last_at < p_now - p_idle FOR UPDATE SKIP LOCKED) old
   WHERE s.tenant_id = v_tenant AND s.scope = old.scope AND s.key_hash = old.key_hash;
  GET DIAGNOSTICS n = ROW_COUNT;
  DELETE FROM public.audit_refusal_budget b USING (
      SELECT x.key_hash FROM public.audit_refusal_budget x
       WHERE x.tenant_id = v_tenant AND x.skipped = 0 AND x.window_start < p_now - p_idle FOR UPDATE SKIP LOCKED) old
   WHERE b.tenant_id = v_tenant AND b.key_hash = old.key_hash;
  GET DIAGNOSTICS k = ROW_COUNT;
  SELECT b.skipped INTO v_skipped FROM public.audit_refusal_budget b
   WHERE b.tenant_id = v_tenant AND b.whole_chain AND b.skipped > 0 FOR UPDATE SKIP LOCKED;
  IF FOUND THEN
    UPDATE public.audit_refusal_budget b SET skipped = 0 WHERE b.tenant_id = v_tenant AND b.whole_chain;
    PERFORM public.audit_append(v_tenant, 'REFUSALS_SUMMARY', 'system', 'refusals:' || v_skipped, 'FAILURE', '-');
  END IF;
  RETURN n + k;
END
$$;

-- ---------------------------------------------------------------------------
-- 5. Type REFUSALS_SUMMARY. La nouvelle liste contient l'ancienne.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_log DROP CONSTRAINT audit_log_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_type_check CHECK (type IN (
               'AUTH_SUCCESS','AUTH_FAILURE','LOGOUT','ACCESS_DENIED','FILE_IMPORTED','FILE_REJECTED',
               'ROI_VALIDATED','ROI_REFUSED','COPY_ISSUED','COPY_ISSUED_DEGRADED','COPY_DOWNLOADED',
               'EXTRACTION_PERFORMED','EXTRACTION_DENIED','VERIFICATION_PERFORMED','COPY_ANALYZED',
               'RESEARCH_EXPORT','RESEARCH_EXPORT_REFUSED','ROLE_CHANGE','KEY_REGISTRY_CHANGE','KEY_ROTATION',
               'ORIGINAL_HASH_MISMATCH','ALERT_RAISED','SERVICE_NOT_CONFIGURED','COPY_VIEWED','COPY_REFUSED',
               'EXCHANGE_CLOSED','CHAIN_ANCHORED','CHAIN_VERIFIED','ORIGINALS_CHECKED','ORPHAN_FILE','ORPHANS_CHECKED',
               'REFUSALS_SUMMARY'));

-- ---------------------------------------------------------------------------
-- 6. Fichiers refusés, extractions refusées, copies non marquées : api compte les entrées récentes d'un acteur
--    dans le journal (AuditRepository.activityAlert), puis appelle security_alert. Aucun compteur à part.
-- ---------------------------------------------------------------------------
CREATE INDEX audit_log_by_actor ON audit_log (tenant_id, actor, type, ts_ms);

-- ---------------------------------------------------------------------------
-- 7. Droits et propriété. Aucun compte de l'application n'écrit ces tables ; api lit les compteurs d'alerte.
--    api_owner, sans connexion, ne lit du journal que le numéro de ses entrées.
-- ---------------------------------------------------------------------------
GRANT SELECT (tenant_id, seq) ON audit_log TO api_owner;
GRANT SELECT ON security_alert TO api_app;

REVOKE ALL ON FUNCTION
  security_alert_raise(UUID, TEXT, BYTEA, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ),
  security_alert(TEXT, TEXT, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ),
  audit_refusal_take(UUID, BYTEA, INTEGER, INTEGER, INTERVAL, TIMESTAMPTZ),
  audit_refusal_allowed(TEXT, INTEGER, INTEGER, INTERVAL, TIMESTAMPTZ),
  security_counter_hit(UUID, TEXT, BYTEA, BYTEA, INTEGER, INTERVAL, TIMESTAMPTZ),
  login_refused(UUID, BYTEA, BYTEA, TEXT, TEXT, BOOLEAN, INTEGER, INTERVAL, INTEGER, INTERVAL, INTEGER, INTEGER, INTEGER,
                INTEGER, INTERVAL, TEXT, TIMESTAMPTZ),
  login_succeeded(BYTEA, BYTEA, TEXT, INTEGER, INTEGER, INTERVAL, TEXT, TIMESTAMPTZ),
  security_watch_sweep(INTERVAL, TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION security_alert(TEXT, TEXT, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ)
  TO api_app, iam_app, iam_admin;
GRANT EXECUTE ON FUNCTION audit_refusal_allowed(TEXT, INTEGER, INTEGER, INTERVAL, TIMESTAMPTZ) TO api_app, iam_app;
GRANT EXECUTE ON FUNCTION
  login_refused(UUID, BYTEA, BYTEA, TEXT, TEXT, BOOLEAN, INTEGER, INTERVAL, INTEGER, INTERVAL, INTEGER, INTEGER, INTEGER,
                INTEGER, INTERVAL, TEXT, TIMESTAMPTZ),
  login_succeeded(BYTEA, BYTEA, TEXT, INTEGER, INTEGER, INTERVAL, TEXT, TIMESTAMPTZ),
  security_watch_sweep(INTERVAL, TIMESTAMPTZ) TO iam_app;

ALTER TABLE security_counter     OWNER TO api_owner;
ALTER TABLE security_alert       OWNER TO api_owner;
ALTER TABLE audit_refusal_budget OWNER TO api_owner;
ALTER FUNCTION security_alert_raise(UUID, TEXT, BYTEA, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION security_alert(TEXT, TEXT, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION audit_refusal_take(UUID, BYTEA, INTEGER, INTEGER, INTERVAL, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION audit_refusal_allowed(TEXT, INTEGER, INTEGER, INTERVAL, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION security_counter_hit(UUID, TEXT, BYTEA, BYTEA, INTEGER, INTERVAL, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION login_refused(UUID, BYTEA, BYTEA, TEXT, TEXT, BOOLEAN, INTEGER, INTERVAL, INTEGER, INTERVAL, INTEGER, INTEGER,
                             INTEGER, INTEGER, INTERVAL, TEXT, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION login_succeeded(BYTEA, BYTEA, TEXT, INTEGER, INTEGER, INTERVAL, TEXT, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION security_watch_sweep(INTERVAL, TIMESTAMPTZ) OWNER TO api_owner;
