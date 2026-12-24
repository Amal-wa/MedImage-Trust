-- =============================================================================
-- V11 : comptes gérés par l'API d'iam, code d'activation à usage unique.
-- Voir middleware/iam/docs/iam.md, « Comptes et activation ».
--
-- 1. account
--    - password_phc peut être nul : compte « à activer ». Personne d'autre que son
--      titulaire ne choisit son mot de passe. Un tel compte n'a aucun second facteur.
--    - un administrateur n'a aucun autre rôle (SEC10, MT30 : ni images, ni clés, ni
--      journal). Un compte existant qui cumule fait échouer cette migration : retirer
--      l'un des rôles d'abord. Rien n'est changé en cas d'échec.
--    - sessions_from : une session ouverte avant cet instant n'est plus prolongée
--      (compte désactivé, second facteur réinitialisé).
-- 2. account_activation : un code par compte et par usage, valable 24 heures au plus.
--    Seul son condensat Argon2id est gardé. Un seul code ouvert par compte.
-- 3. Droits de iam_account_manager (WildFly, API d'administration) : créer un compte sans
--    mot de passe, changer ses rôles, le désactiver, retirer son second facteur, émettre un
--    code. Ni lecture, ni écriture d'un mot de passe ; aucun DELETE. iam_admin reste réservé
--    aux outils : WildFly ne l'utilise jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.account') IS NULL OR to_regprocedure('public.medimage_current_tenant()') IS NULL THEN
    RAISE EXCEPTION 'V11__iam_account_api : migrations V1 à V6 absentes' USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_account_manager') THEN
    CREATE ROLE iam_account_manager NOLOGIN;   -- tests ; en production, déjà créé (roles.conf)
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Comptes
-- ---------------------------------------------------------------------------
ALTER TABLE account ALTER COLUMN password_phc DROP NOT NULL;
ALTER TABLE account ADD CONSTRAINT account_pending_without_totp
  CHECK (password_phc IS NOT NULL OR (totp_secret_enc IS NULL AND NOT totp_confirmed));
ALTER TABLE account ADD CONSTRAINT account_admin_exclusive
  CHECK (NOT ('administrateur' = ANY (roles)) OR cardinality(roles) = 1);
ALTER TABLE account ADD COLUMN sessions_from TIMESTAMPTZ;

COMMENT ON COLUMN account.password_phc IS
  'Argon2id (PHC) ; nul : compte à activer, aucune connexion possible.';
COMMENT ON COLUMN account.sessions_from IS
  'Une session authentifiée avant cet instant n''est plus prolongée ; nul : aucune limite.';

-- ---------------------------------------------------------------------------
-- 2. Codes d'activation
-- ---------------------------------------------------------------------------
CREATE TABLE account_activation (
  id         UUID        PRIMARY KEY,
  tenant_id  UUID        NOT NULL REFERENCES tenant (id),
  account_id UUID        NOT NULL,
  purpose    TEXT        NOT NULL CHECK (purpose IN ('creation', 'second_facteur')),
  code_phc   TEXT        NOT NULL CHECK (code_phc ~
               '^\$argon2id\$v=19\$m=[1-9][0-9]{3,6},t=[1-9][0-9]?,p=[1-9][0-9]?\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$'),
  created_by UUID        NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  closed_at  TIMESTAMPTZ,
  FOREIGN KEY (tenant_id, account_id) REFERENCES account (tenant_id, id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES account (tenant_id, id),
  CHECK (created_by <> account_id),
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours'),
  CHECK (closed_at IS NULL OR closed_at >= created_at)
);
CREATE UNIQUE INDEX account_activation_one_open ON account_activation (tenant_id, account_id) WHERE closed_at IS NULL;
COMMENT ON TABLE account_activation IS
  'Codes d''activation à usage unique (condensat Argon2id seulement). closed_at : code utilisé, remplacé ou annulé.';

ALTER TABLE account_activation ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_activation FORCE  ROW LEVEL SECURITY;
CREATE POLICY account_activation_tenant ON account_activation
  USING (tenant_id = medimage_current_tenant()) WITH CHECK (tenant_id = medimage_current_tenant());

-- ---------------------------------------------------------------------------
-- 3. Droits
-- ---------------------------------------------------------------------------
REVOKE ALL ON account_activation FROM PUBLIC;

GRANT SELECT (id, tenant_id, login, roles, etab, disabled, totp_confirmed, sessions_from) ON account
  TO iam_account_manager;
GRANT INSERT (id, tenant_id, login, roles, etab) ON account TO iam_account_manager;
GRANT UPDATE (roles, disabled, sessions_from, totp_secret_enc, totp_confirmed, totp_pending_enc) ON account
  TO iam_account_manager;
GRANT SELECT (id, tenant_id, account_id, used_at) ON recovery_code TO iam_account_manager;
GRANT UPDATE (used_at) ON recovery_code TO iam_account_manager;
GRANT SELECT, INSERT ON account_activation TO iam_account_manager;
GRANT UPDATE (closed_at) ON account_activation TO iam_account_manager;

-- Activation par le titulaire (iam_app) : lire le code ouvert, le fermer. Mot de passe et TOTP : droits de V3.
GRANT SELECT ON account_activation TO iam_app;
GRANT UPDATE (closed_at) ON account_activation TO iam_app;

-- Outils (disable-account.sh, reset-mfa.sh) : fermer les sessions, annuler un code ouvert.
GRANT UPDATE (sessions_from) ON account TO iam_admin;
GRANT SELECT ON account_activation TO iam_admin;
GRANT UPDATE (closed_at) ON account_activation TO iam_admin;

ALTER TABLE account_activation OWNER TO iam_owner;
