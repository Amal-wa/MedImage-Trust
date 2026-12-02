/*
 * Conversion d'une liste de mots de passe courants (un par ligne, UTF-8) en condensats SHA3-224 pour iam.
 *
 *   mvn -B -f middleware/pom.xml -pl iam -am -DskipTests compile
 *   java -cp middleware/iam/target/classes scripts/dev/CommonPasswordDigests.java <liste.txt> <source> \
 *        <sha256-de-la-liste> <licence> \
 *        middleware/iam/src/main/resources/tn/medimagetrust/iam/password/common-passwords.sha3-224.txt
 *
 * Chaque ligne non vide est une entrée, prise telle quelle (ni espace retiré, ni ligne « # » sautée : une liste
 * publiée n'a pas de commentaires, et un mot de passe peut commencer par #). TOUTES les entrées sont gardées, quelle
 * que soit leur longueur. Condensat = PasswordPolicy.listDigest : SHA3-224(UTF-8(repli(NFKC(entrée)))), la
 * fonction même que le serveur applique à un mot de passe saisi (PasswordPolicy.isCommon). Les condensats sont triés
 * (ordre des octets non signés, celui des chaînes hexadécimales minuscules) et dédoublonnés : le serveur les cherche
 * par dichotomie et refuse au démarrage un fichier non trié.
 *
 * Le SHA-256 donné est contrôlé sur la liste lue : s'il diffère, rien n'est écrit. Le fichier produit ne contient aucun
 * mot de passe en clair ; la liste source n'est jamais commitée (la télécharger hors du dépôt ou dans un dossier ignoré
 * par git). Lancement par le JDK (programme d'un seul fichier, JEP 330) : ne fait pas partie du build ni du WAR.
 */
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import tn.medimagetrust.iam.password.PasswordPolicy;

public final class CommonPasswordDigests {

    private CommonPasswordDigests() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 5) {
            throw new IllegalArgumentException("usage : <liste.txt> <source> <sha256-de-la-liste> <licence> <sortie>");
        }
        byte[] source = Files.readAllBytes(Path.of(args[0]));
        HexFormat hex = HexFormat.of();
        String sha256 = hex.formatHex(MessageDigest.getInstance("SHA-256").digest(source));
        if (!sha256.equals(args[2])) {
            throw new IllegalStateException("SHA-256 de la liste différent de celui annoncé : " + sha256);
        }
        String text = new String(source, StandardCharsets.UTF_8);
        if (text.startsWith("﻿")) {
            text = text.substring(1);
        }
        List<byte[]> digests = new ArrayList<>();
        for (String line : text.split("\r?\n", -1)) {
            if (!line.isEmpty()) {
                digests.add(PasswordPolicy.listDigest(line));
            }
        }
        byte[] sorted = PasswordPolicy.sortedUnique(digests);
        int count = sorted.length / PasswordPolicy.DIGEST_BYTES;
        List<String> lines = new ArrayList<>(count + 8);
        lines.add("# Mots de passe courants refusés par iam, en condensats SHA3-224 (NIST SP 800-63B §3.1.1.2).");
        lines.add("# Source : " + args[1]);
        lines.add("# SHA-256 de la liste source : " + sha256);
        lines.add("# Licence de la source : " + args[3]);
        lines.add("# Produit le " + LocalDate.now() + " par scripts/dev/CommonPasswordDigests.java : " + digests.size()
                + " entrées (toutes, sans filtre de longueur), " + count + " condensats");
        lines.add("# Condensat = PasswordPolicy.listDigest : SHA3-224(UTF-8(repli de casse(NFKC(entrée)))) ;");
        lines.add("# triés (octets non signés), sans doublon : recherche dichotomique côté serveur.");
        lines.add("# Aucun mot de passe en clair dans ce fichier ; la liste source n'est pas versionnée.");
        for (int i = 0; i < count; i++) {
            int from = i * PasswordPolicy.DIGEST_BYTES;
            lines.add(hex.formatHex(sorted, from, from + PasswordPolicy.DIGEST_BYTES));
        }
        Files.write(Path.of(args[4]), lines, StandardCharsets.UTF_8);
    }
}
