# Package `stego` : jeton S

Package `tn.medimagetrust.stego` (module api). Dépend de `crypto` et d'`embedding` seulement (règle ArchUnit 11) :
aucune dépendance vers `watermark` ni `fingerprint`. Exigence SEC-D01 (dossier §4.2 et §8.3).

## Format (format 2, prompt 10b)

Les 64 octets de la partition S sont le jeton scellé lui-même, sans aucun octet en clair :

```
S       = nonce(12) ‖ chiffré(36) ‖ étiquette GCM(16)                      64 octets
clair   = référence de dossier(16) ‖ version(1) = 0x02 ‖ zéros(19)          36 octets
AAD     = "MIT-S-v1" ‖ version(1) ‖ emissionId(16) ‖ issuerId(4) ‖ kid(2)   31 octets (entiers gros-boutistes)
K_S     = HKDF(K_tok, "MIT-S-v1" ‖ 0x00 ‖ emissionId)                       sous-clé par émission, inchangée
nonce   = 96 bits de SecureRandom à chaque scellement
```

Construction et ouverture dans `CryptoService.sealTokenS(kid, version, emissionId, issuerId, référence)` et
`openTokenS(kid, version, emissionId, issuerId, S)`. À l'ouverture, la version du clair et les 19 zéros sont vérifiés
en temps constant ; tout écart (kid ou version faux, autre émission ou autre émetteur, octet modifié, version du clair
différente, bourrage non nul, taille invalide) donne le même refus, sans détail ni donnée partielle.

Le kid et la version ne sont plus dans S : l'appelant les fournit. En pratique, ils viennent de la charge W (lecture
branchée au prompt 14) ; le registre d'émission enregistre aussi le kid de chaque émission et peut les fournir.
Flux recherche sans autorisation : S = 64 octets de `SecureRandom` (`embedWithoutToken`), indistinguables d'un jeton
sans la clé.

## API

| Méthode | Rôle |
|---|---|
| `embed(session, folderReference16, emissionId16, issuerId, kid)` | scelle la référence et écrit les 64 octets dans S |
| `embedWithoutToken(session)` | flux recherche sans autorisation : 64 octets aléatoires |
| `extract(copy, partitions, emissionId16, issuerId, kid, version)` | lit S et ouvre le jeton ; renvoie `Token(folderReference, kid)` |

Échec fermé : une seule `StegoException`, message fixe, aucune cause, aucune donnée partielle. Les tableaux
intermédiaires (clair, S, référence) sont mis à zéro après usage ; `Token.toString()` masque la référence. Aucun
octet de jeton ni aucune référence dans un message ou un journal.

## Raisons du format

- **Indistinguabilité (SEC-D01, §4.2).** Sans la clé, S est la sortie d'AES-GCM (nonce aléatoire, chiffré, étiquette) :
  aucune position constante, aucune structure. Le format 1 (prompt 10) laissait en clair une version (`0x01`) et un kid :
  une partition S portant un jeton se distinguait de 64 octets aléatoires, et le flux recherche sans autorisation se
  reconnaissait.
- **Liaison au contexte.** La version et le kid passent dans l'AAD : un appelant qui se trompe de kid ou de version
  échoue comme un attaquant. La version est aussi dans le clair, vérifiée à l'ouverture, et les 19 zéros forment une
  redondance contrôlée.
- **Taille.** 12 + 36 + 16 = 64 octets : le clair occupe toute la place laissée par le nonce et l'étiquette.

## Comparaison avec la proposition du prompt 10

La proposition notée au prompt 10 était : imiter l'en-tête dans le S aléatoire (premier octet `0x01` et un kid actif),
ou chiffrer l'en-tête. Le format 2 applique la seconde voie, en plus strict (plus d'en-tête du tout). La première
voie est écartée :

- elle rendait les deux flux identiques entre eux, mais pas indistinguables d'octets aléatoires : le premier octet
  constant et le kid lisible signalent toujours une image marquée par MedImage-Trust, et le kid situe l'émission dans
  le temps (période de clé) ;
- le flux recherche devait connaître le kid actif pour l'imiter.

Ce que coûte le format 2 : S ne se lit plus seul, il faut le kid et la version (W ou registre). Le registre enregistre
déjà le kid de chaque émission (rotation des clés, `FingerprintService.forKid`) : ce coût ne justifie pas l'autre
format.

## Écart avec le dossier v2.6 (à reporter dans la v2.7)

| Élément | Dossier v2.6 §8.3 | Format 2 |
|---|---|---|
| Partition S | `version(1) ‖ kid(2) ‖ nonce(12) ‖ chiffré(32) ‖ étiquette(16) ‖ bourrage(1)` | `nonce(12) ‖ chiffré(36) ‖ étiquette(16)` |
| Clair | `référence(16) ‖ issuerId(4) ‖ indicateur de protocole(1) ‖ zéros(11)` | `référence(16) ‖ version(1) ‖ zéros(19)` |
| AAD | `"MIT-S-v1" ‖ emissionId ‖ issuerId ‖ kid` | `"MIT-S-v1" ‖ version ‖ emissionId ‖ issuerId ‖ kid` |
| Kid et version | lus dans S | fournis par l'appelant (W, registre) |
| Émetteur | dans le clair et dans l'AAD | dans l'AAD seulement (même garantie d'intégrité) |
| Indicateur de protocole | dans le clair | retiré de S : l'octet de flux de W le porte déjà |

## Tests

`StegoServiceTest` :

- 20 copies (fantômes 512 × 512, F, S et W écrits), partitions recalculées sur la copie : la bonne clé redonne la
  référence attendue ;
- kid inconnu, même kid avec une autre clé, kid faux fourni par l'appelant, version fausse (`0x01`, `0x03`) : échec ;
- autre identifiant d'émission, autre émetteur, identifiant absent : échec ;
- jeton de l'image A recopié dans la partition S de l'image B : échec (AAD) ;
- S aléatoire (flux recherche, et 20 S aléatoires) : échec ;
- la référence n'apparaît en clair ni dans S, ni dans les octets des pixels, ni dans les sorties, les journaux ou
  `Token.toString()`.

`TokenSTest` (crypto) : aller-retour sur 64 octets, refus si kid, version, émission ou émetteur changent, octet du
nonce, du chiffré ou de l'étiquette modifié, bourrage non nul ou autre version dans le clair, tailles invalides,
reconstruction indépendante de K_S et de l'AAD, 100 000 scellements sans nonce en double.

`TokenSIndistinguishabilityTest` (crypto) : 10 000 jetons au cas le plus défavorable (même référence, même émission,
même émetteur, même kid), 10 000 S aléatoires à graine fixe. Pour chaque position : jamais constante ; χ² d'adéquation à
la loi uniforme et χ² d'homogénéité face aux S aléatoires, 255 degrés de liberté. Seuil : α = 10⁻⁶ par famille, réparti
sur 64 positions (Bonferroni), quantile de Wilson-Hilferty : **400,6**. Mesure : χ² maximal 284,5 (adéquation) et 309,1
(homogénéité). Le test du test vérifie que ce seuil détecte l'ancien format (premier octet constant) et un octet tiré
parmi 192 valeurs. Les nonces venant de `SecureRandom`, la probabilité d'un faux échec reste inférieure à 2 × 10⁻⁶.
