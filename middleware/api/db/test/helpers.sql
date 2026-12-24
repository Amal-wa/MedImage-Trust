-- Fonctions communes des tests SQL des données métier (003, 004). Incluses par \ir, dans le schéma temporaire.
-- Exécute p_sql sous p_role, tenant de session p_tenant, et exige le SQLState p_state (et le message, s'il est donné).
CREATE FUNCTION pg_temp.expect_fail(p_role TEXT, p_tenant UUID, p_sql TEXT, p_state TEXT, p_label TEXT, p_msg TEXT DEFAULT NULL)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
    EXECUTE format('SET LOCAL ROLE %I', p_role);
    EXECUTE p_sql;
    RAISE EXCEPTION 'AUCUNE_ERREUR' USING ERRCODE = 'XX999';
  EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE = 'XX999' THEN
      RAISE EXCEPTION 'ECHEC DU TEST (accepté à tort) : %', p_label USING ERRCODE = 'XX998';
    ELSIF SQLSTATE <> p_state OR (p_msg IS NOT NULL AND SQLERRM <> p_msg) THEN
      RAISE EXCEPTION 'ECHEC DU TEST : % (SQLState % au lieu de % : %)', p_label, SQLSTATE, p_state, SQLERRM
        USING ERRCODE = 'XX998';
    END IF;
  END;
  RAISE NOTICE 'ok   refusé  [%] %', p_role, p_label;
END $$;

-- Exécute p_sql sous p_role dans le tenant p_tenant : doit réussir.
CREATE FUNCTION pg_temp.run(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql;
  RESET ROLE;
END $$;

CREATE FUNCTION pg_temp.visible(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS BIGINT LANGUAGE plpgsql AS $$
DECLARE n BIGINT;
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql INTO n;
  RESET ROLE;
  RETURN n;
END $$;

-- UUID et condensat déterministes, lisibles dans les tests.
CREATE FUNCTION pg_temp.u(p TEXT) RETURNS UUID LANGUAGE sql IMMUTABLE AS $$ SELECT md5('mit-test:' || p)::uuid $$;
CREATE FUNCTION pg_temp.h(p TEXT) RETURNS BYTEA LANGUAGE sql IMMUTABLE AS $$ SELECT sha256(convert_to(p, 'UTF8')) $$;
DO $$ BEGIN
  -- Le schéma temporaire est appelé sous d'autres rôles.
  EXECUTE format('GRANT USAGE ON SCHEMA %I TO PUBLIC', (SELECT nspname FROM pg_namespace WHERE oid = pg_my_temp_schema()));
END $$;
