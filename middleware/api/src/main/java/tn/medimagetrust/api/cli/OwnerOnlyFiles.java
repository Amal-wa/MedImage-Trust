package tn.medimagetrust.api.cli;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.Set;

/** Fichiers sensibles de l'outil : lisibles et écrits par leur seul propriétaire. */
final class OwnerOnlyFiles {

    private OwnerOnlyFiles() {
    }

    /** Première ligne d'un fichier fermé au groupe et aux autres. */
    static char[] firstLine(Path file) {
        try {
            if (posix(file)) {
                Set<PosixFilePermission> open = EnumSet.copyOf(Files.getPosixFilePermissions(file));
                open.removeAll(PosixFilePermissions.fromString("rwx------"));
                if (!open.isEmpty()) {
                    throw new IllegalStateException("Fichier du mot de passe de la base ouvert au groupe ou aux autres "
                            + "(600 attendu)");
                }
            }
            String line = Files.readString(file, StandardCharsets.UTF_8).lines().findFirst().orElse("").strip();
            if (line.isEmpty()) {
                throw new IllegalStateException("Mot de passe de la base vide");
            }
            return line.toCharArray();
        } catch (IOException e) {
            throw new IllegalStateException("Fichier du mot de passe de la base illisible");
        }
    }

    /** Écrit un nouveau fichier (600) ; un fichier existant n'est jamais remplacé. */
    static void writeNew(Path file, byte[] content) {
        Path target = file.toAbsolutePath();
        FileAttribute<?>[] mode = posix(target)
                ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        try (FileChannel out = FileChannel.open(target, Set.of(StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE), mode)) {
            ByteBuffer buffer = ByteBuffer.wrap(content);
            while (buffer.hasRemaining()) {
                out.write(buffer);
            }
            out.force(true);
        } catch (FileAlreadyExistsException e) {
            throw new IllegalStateException("Le fichier existe déjà : il n'est pas remplacé");
        } catch (IOException e) {
            throw new IllegalStateException("Fichier impossible à écrire");
        }
    }

    private static boolean posix(Path file) {
        return file.getFileSystem().supportedFileAttributeViews().contains("posix");
    }
}
