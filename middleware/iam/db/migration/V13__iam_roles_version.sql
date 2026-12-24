-- =============================================================================
-- V13 : version des rôles d'un compte. Voir middleware/iam/docs/iam.md, « Comptes et activation ».
--
-- Un jeton d'accès porte ses rôles pendant 5 minutes au plus. Un rôle retiré restait donc actif jusqu'à
-- l'expiration du jeton. Le jeton porte maintenant aussi la version des rôles du compte ; api et iam la
-- comparent à cette colonne à chaque requête : rôles changés, jeton refusé tout de suite.
--
-- 1. roles_version augmente de 1 à chaque changement de roles, par un déclencheur : aucune voie (API, outils,
--    correction à la main) ne peut changer les rôles sans changer la version. Aucun rôle n'a le droit
--    d'écrire la colonne, et une valeur écrite est remplacée.
-- 2. revocation_reader lit cette colonne en plus des quatre de V12, jamais les rôles.
-- =============================================================================

DO $$
BEGIN
  IF to_regprocedure('public.iam_forget_password(uuid)') IS NULL THEN
    RAISE EXCEPTION 'V13__iam_roles_version : migration V12 absente' USING ERRCODE = '55000';
  END IF;
END
$$;

ALTER TABLE account ADD COLUMN roles_version INTEGER NOT NULL DEFAULT 1 CHECK (roles_version > 0);
COMMENT ON COLUMN account.roles_version IS
  'Version des rôles, portée par les jetons d''accès ; écrite par le déclencheur account_roles_version seulement.';

CREATE FUNCTION iam_roles_version() RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.roles_version := 1;
  ELSIF NEW.roles IS DISTINCT FROM OLD.roles THEN
    NEW.roles_version := OLD.roles_version + 1;  -- dépassement : erreur, changement refusé
  ELSE
    NEW.roles_version := OLD.roles_version;
  END IF;
  RETURN NEW;
END
$$;
COMMENT ON FUNCTION iam_roles_version() IS 'Déclencheur : version des rôles, jamais choisie par l''appelant.';
REVOKE ALL ON FUNCTION iam_roles_version() FROM PUBLIC;
ALTER FUNCTION iam_roles_version() OWNER TO iam_owner;

CREATE TRIGGER account_roles_version BEFORE INSERT OR UPDATE ON account
  FOR EACH ROW EXECUTE FUNCTION iam_roles_version();

GRANT SELECT (roles_version) ON account TO revocation_reader, iam_account_manager;
