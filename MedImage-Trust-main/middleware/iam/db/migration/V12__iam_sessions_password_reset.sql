-- =============================================================================
-- V12 : fermeture immédiate des sessions, mot de passe oublié, origine d'un code.
-- Voir middleware/iam/docs/iam.md, « Comptes et activation ».
--
-- 1. revocation_reader (api et filtres d'iam) lit, pour un compte, s'il est désactivé et
--    depuis quand ses sessions valent. Tout jeton d'accès est comparé à ces deux colonnes à
--    chaque requête : désactiver un compte ferme ses sessions tout de suite. Rien d'autre du
--    compte n'est lisible (ni identifiant de connexion, ni rôles, ni mot de passe).
-- 2. account_activation
--    - origin_ip : pseudonyme (HMAC) de l'adresse de l'administrateur qui a émis le code. Un
--      compte activé depuis la même adresse lève une alerte. Jamais l'adresse en clair.
--    - usage mot_de_passe : mot de passe oublié, même compte.
-- 3. iam_forget_password : retire le mot de passe et le second facteur d'un compte. Seule voie
--    ouverte à iam_account_manager : il peut retirer un mot de passe, jamais en écrire un.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.account_activation') IS NULL THEN
    RAISE EXCEPTION 'V12__iam_sessions_password_reset : migration V11 absente' USING ERRCODE = '55000';
  END IF;
END
$$;

GRANT SELECT (tenant_id, id, disabled, sessions_from) ON account TO revocation_reader;

ALTER TABLE account_activation ADD COLUMN origin_ip TEXT CHECK (origin_ip ~ '^[0-9a-f]{16}$');
COMMENT ON COLUMN account_activation.origin_ip IS
  'Pseudonyme (HMAC-SHA256 tronqué, clé secrète d''iam) de l''adresse de l''administrateur ; nul : code émis avant V12.';
ALTER TABLE account_activation DROP CONSTRAINT account_activation_purpose_check;
ALTER TABLE account_activation ADD CONSTRAINT account_activation_purpose_check
  CHECK (purpose IN ('creation', 'second_facteur', 'mot_de_passe'));

CREATE FUNCTION iam_forget_password(p_account UUID) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  UPDATE public.account
     SET password_phc = NULL, totp_secret_enc = NULL, totp_pending_enc = NULL, totp_confirmed = false
   WHERE tenant_id = public.medimage_current_tenant() AND id = p_account
     AND password_phc IS NOT NULL AND NOT disabled AND NOT ('service' = ANY (roles));
  RETURN FOUND;
END
$$;
COMMENT ON FUNCTION iam_forget_password(UUID) IS
  'Mot de passe oublié : retire mot de passe et second facteur d''un compte actif du tenant de la session. Faux : rien changé.';

REVOKE ALL ON FUNCTION iam_forget_password(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION iam_forget_password(UUID) TO iam_account_manager;
ALTER FUNCTION iam_forget_password(UUID) OWNER TO iam_owner;
