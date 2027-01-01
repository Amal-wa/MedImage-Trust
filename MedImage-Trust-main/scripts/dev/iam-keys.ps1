# Magasin de clés d'iam pour le DÉVELOPPEMENT (Windows) : même contenu que iam-keys.sh.
# PKCS#12 avec une clé de signature Ed25519 active tout de suite (alias mit-sign-<secondes Unix>), une clé symétrique
# de 256 bits des codes et jetons de rafraîchissement (alias mit-local-<secondes Unix>), la clé AES-256 du TOTP (alias
# mit-totp-aes) et la clé HMAC-SHA256 des compteurs de ralentissement (alias mit-throttle-hmac), générées par keytool.
#
# Usage : .\scripts\dev\iam-keys.ps1
#   Dossier : $env:MEDIMAGE_DEV_KEYS_DIR, sinon .dev\iam\ à la racine du dépôt (ignoré par git : vérifié ci-dessous).
#   Le mot de passe est tiré au hasard et écrit dans keystore.env, jamais affiché ni versionné.
# Ne jamais utiliser ce magasin en production (voir scripts/wildfly/iam-keys.cli).
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dir = if ($env:MEDIMAGE_DEV_KEYS_DIR) { $env:MEDIMAGE_DEV_KEYS_DIR } else { Join-Path $root '.dev\iam' }
$store = Join-Path $dir 'iam-keys.p12'
$envFile = Join-Path $dir 'keystore.env'
$keytool = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin\keytool.exe' } else { 'keytool' }

if (Test-Path $store) {
    Write-Output "Magasin déjà présent : $store (rien à faire ; supprimez-le pour en créer un neuf)."
    exit 0
}

New-Item -ItemType Directory -Force -Path $dir | Out-Null

# Dans le dépôt, le dossier doit être ignoré par git AVANT d'y écrire une clé.
if ($dir.StartsWith($root)) {
    git -C $root check-ignore -q $store
    if ($LASTEXITCODE -ne 0) {
        throw "$store ne serait pas ignoré par git ; aucune clé créée."
    }
}

$bytes = New-Object byte[] 24
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()   # PowerShell 5.1 et 7
$rng.GetBytes($bytes)
$rng.Dispose()
$password = [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
$env:MEDIMAGE_IAM_KEYSTORE_PASSWORD = $password
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

& $keytool -genkeypair -keyalg Ed25519 -alias "mit-sign-$now" -dname 'CN=medimage-iam-dev' -validity 3650 `
    -storetype PKCS12 -keystore $store -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
if ($LASTEXITCODE -ne 0) { throw 'keytool -genkeypair a échoué' }
& $keytool -genseckey -keyalg AES -keysize 256 -alias mit-totp-aes `
    -storetype PKCS12 -keystore $store -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
if ($LASTEXITCODE -ne 0) { throw 'keytool -genseckey a échoué' }
& $keytool -genseckey -keyalg AES -keysize 256 -alias "mit-local-$now" `
    -storetype PKCS12 -keystore $store -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
if ($LASTEXITCODE -ne 0) { throw 'keytool -genseckey (mit-local) a échoué' }
& $keytool -genseckey -keyalg HmacSHA256 -keysize 256 -alias mit-throttle-hmac `
    -storetype PKCS12 -keystore $store -storepass:env MEDIMAGE_IAM_KEYSTORE_PASSWORD
if ($LASTEXITCODE -ne 0) { throw 'keytool -genseckey (mit-throttle-hmac) a échoué' }
Set-Content -Path $envFile -Value "MEDIMAGE_IAM_KEYSTORE_PASSWORD=$password" -Encoding ascii
Remove-Item Env:\MEDIMAGE_IAM_KEYSTORE_PASSWORD

Write-Output "Magasin de dev créé : $store"
Write-Output "Mot de passe : $envFile. Clé de signature active : mit-sign-$now."
