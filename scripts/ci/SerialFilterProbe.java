import javax.crypto.Cipher;
import javax.crypto.SealedObject;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

/**
 * Preuve du filtre de désérialisation : des objets sont réellement désérialisés, et chaque résultat est écrit.
 *
 * <pre>
 *   java -Djdk.serialFilter=… SerialFilterProbe.java            dans cette JVM (scripts/ci/checks-test.sh)
 *   java --add-modules jdk.attach SerialFilterProbe.java &lt;pid&gt;   dans la JVM de WildFly en service (banc), par un agent
 * </pre>
 *
 * Code de sortie : 0 si tout est comme attendu, 1 sinon. Banc et CI seulement, jamais livré.
 */
public final class SerialFilterProbe {

    /** Classe de l'application, absente de toute liste. */
    public static final class Stranger implements Serializable {
        private static final long serialVersionUID = 1L;
    }

    private SerialFilterProbe() {
    }

    public static void main(String[] args) throws Exception {
        String result = args.length == 0 ? report() : inside(args[0]);
        System.out.print(result);
        if (result.isEmpty() || result.contains("ÉCHEC")) {
            System.exit(1);
        }
    }

    /** Appelée par la JVM visée ; {@code out} : fichier du résultat. */
    public static void agentmain(String out, Instrumentation unused) throws IOException {
        Files.writeString(Path.of(out), report());
    }

    private static String report() {
        Map<String, Object> refused = new LinkedHashMap<>();
        refused.put("classe hors liste", new Stranger());
        refused.put("collection du JDK", new ArrayList<>(List.of("x")));
        refused.put("tableau d'objets", new Object[] {"x"});
        refused.put("tableau trop grand", new byte[2_049]);
        refused.put("classe permise dans une classe refusée", new Object[] {new SecretKeySpec(new byte[16], "AES")});
        StringBuilder out = new StringBuilder();
        refused.forEach((name, value) -> out.append(line(name, value, false)));
        // Ce dont WildFly a besoin pour ouvrir le magasin d'identifiants de prod.
        out.append(line("clé du magasin d'identifiants", new SecretKeySpec(new byte[64], "AES"), true));
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"));
            out.append(line("clé scellée du magasin d'identifiants", new SealedObject(new byte[200], cipher), true));
        } catch (GeneralSecurityException | IOException e) {
            out.append("ÉCHEC : clé scellée non préparée\n");
        }
        return out.toString();
    }

    private static String line(String name, Object value, boolean accepted) {
        String seen;
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (ObjectOutputStream o = new ObjectOutputStream(bytes)) {
                o.writeObject(value);
            }
            try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
                in.readObject();
                seen = "accepté";
            } catch (InvalidClassException e) {
                seen = String.valueOf(e.getMessage()).contains("REJECTED") ? "refusé par le filtre" : "autre erreur";
            }
        } catch (IOException | ClassNotFoundException | RuntimeException | ExceptionInInitializerError e) {
            seen = "autre erreur : " + e.getClass().getSimpleName();
        }
        boolean ok = seen.equals(accepted ? "accepté" : "refusé par le filtre");
        return (ok ? "OK : " : "ÉCHEC : ") + name + " → " + seen + "\n";
    }

    /** Charge cette classe comme agent dans la JVM {@code pid} et rend son résultat. */
    private static String inside(String pid) throws Exception {
        Path dir = Files.createTempDirectory("serial-filter");
        Path jar = dir.resolve("agent.jar");
        Path out = dir.resolve("resultat");
        Manifest manifest = new Manifest();
        manifest.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        manifest.getMainAttributes().put(new Attributes.Name("Agent-Class"), SerialFilterProbe.class.getName());
        try (JarOutputStream j = new JarOutputStream(Files.newOutputStream(jar), manifest)) {
            for (Class<?> c : new Class<?>[] {SerialFilterProbe.class, Stranger.class}) {
                String name = c.getName().replace('.', '/') + ".class";
                j.putNextEntry(new JarEntry(name));
                try (var in = c.getClassLoader().getResourceAsStream(name)) {
                    j.write(in.readAllBytes());
                }
            }
        }
        Class<?> machine = Class.forName("com.sun.tools.attach.VirtualMachine");
        Object vm = machine.getMethod("attach", String.class).invoke(null, pid);
        try {
            machine.getMethod("loadAgent", String.class, String.class).invoke(vm, jar.toString(), out.toString());
        } finally {
            machine.getMethod("detach").invoke(vm);
        }
        return Files.readString(out, StandardCharsets.UTF_8);
    }
}
