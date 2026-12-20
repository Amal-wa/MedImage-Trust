-- V6 : administration des comptes par les outils d'iam (scripts/prod/disable-account.sh, reset-mfa.sh).
--
-- 1. account.disabled : compte désactivé par un administrateur. iam refuse alors toute connexion, toute
--    ré-authentification, tout échange de code et tout rafraîchissement (la famille présentée est révoquée) ; un jeton
--    d'accès déjà émis expire en 5 minutes au plus. Réversible (disable-account.sh --enable).
-- 2. Droits du compte de l'outil (iam_admin, medimage_admin en prod) :
--    - désactiver ou réactiver un compte (disabled) ;
--    - nouveau second facteur : nouveau secret TOTP non confirmé (totp_secret_enc, totp_confirmed), enrôlement en
--      cours abandonné (totp_pending_enc), anciens codes de secours invalidés (recovery_code.used_at) ;
--    L'événement d'audit de chaque action passe par app_role (medimage_admin en est déjà membre : db/roles.conf).
--    totp_last_step reste inchangé : un ancien code ne peut pas être rejoué.
-- La sécurité au niveau des lignes (V2, V5) s'applique : l'outil n'agit que dans le tenant qu'il pose.

ALTER TABLE account ADD COLUMN disabled BOOLEAN NOT NULL DEFAULT false;

GRANT UPDATE (disabled, totp_secret_enc, totp_confirmed, totp_pending_enc) ON account TO iam_admin;
GRANT UPDATE (used_at) ON recovery_code TO iam_admin;
