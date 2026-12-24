import org.jboss.as.controller.client.ModelControllerClient;
import org.jboss.dmr.ModelNode;
import org.jboss.dmr.ModelType;
import org.jboss.dmr.Property;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Set;

/**
 * Réglages d'une instance WildFly gardés pendant une mise à jour (scripts/update-wildfly.sh). Lancé avec le client
 * d'administration de la distribution (bin/client/jboss-cli-client.jar), connecté à la console locale.
 *
 * <pre>
 *   save &lt;hôte:port&gt; &lt;fichier&gt;              relève les réglages ; fichier créé en 600 : il contient des mots de passe
 *   restore &lt;hôte:port&gt; &lt;fichier&gt; [magasin]  remet ce qui manque : ce magasin d'identifiants seulement, ou toutes les
 *                                           propriétés système et tous les magasins
 *   compare &lt;avant&gt; &lt;après&gt;                 code 3 si un réglage est perdu
 * </pre>
 *
 * <p>Les messages nomment les réglages, jamais leur valeur.</p>
 */
public final class WildflySettings {

    private static final String PROPERTY = "/system-property=*";
    private static final String STORE = "/subsystem=elytron/credential-store=*";
    /** Tout ce que les .cli du projet et bootstrap-postgres.sh créent ou règlent. */
    private static final List<String> WATCHED = List.of(PROPERTY, STORE,
            "/subsystem=elytron/key-store=*", "/subsystem=elytron/key-manager=*", "/subsystem=elytron/server-ssl-context=*",
            "/subsystem=datasources/jdbc-driver=*", "/subsystem=datasources/data-source=*",
            "/subsystem=datasources/xa-data-source=*",
            "/subsystem=undertow/server=*/https-listener=*", "/subsystem=undertow/server=*/host=*",
            "/subsystem=undertow/server=*/host=*/filter-ref=*", "/subsystem=undertow/server=*/host=*/location=*",
            "/subsystem=undertow/server=*/host=*/setting=*",
            "/subsystem=undertow/configuration=filter/response-header=*", "/subsystem=undertow/configuration=filter/rewrite=*",
            "/subsystem=undertow/configuration=filter/error-page=*",
            "/subsystem=undertow/configuration=filter/expression-filter=*", "/subsystem=undertow/configuration=handler/file=*",
            "/subsystem=ee/managed-executor-service=*");
    /** Exemples livrés avec WildFly, que le projet n'utilise pas : une version suivante peut les retirer. */
    private static final Set<String> SAMPLES = Set.of("ExampleDS", "h2", "applicationKS", "applicationKM", "applicationSSC");

    private WildflySettings() {
    }

    public static void main(String[] args) throws IOException {
        switch (args[0]) {
            case "save" -> write(read(args[1]), Path.of(args[2]));
            case "restore" -> restore(args[1], Path.of(args[2]), args.length > 3 ? args[3] : null);
            case "compare" -> System.exit(compare(load(Path.of(args[1])), load(Path.of(args[2]))) ? 0 : 3);
            default -> throw new IllegalArgumentException("save, restore ou compare attendu");
        }
        System.exit(0); // les fils du client ne retiennent pas la JVM
    }

    private static ModelControllerClient connect(String controller) throws IOException {
        int colon = controller.lastIndexOf(':');
        return ModelControllerClient.Factory.create("remote+http", controller.substring(0, colon),
                Integer.parseInt(controller.substring(colon + 1)));
    }

    // ------------------------------------------------------------------------------------------------ relevé

    /** Chemin → {address, value} ; valeurs par défaut absentes, pour comparer deux versions de WildFly. */
    private static ModelNode read(String controller) throws IOException {
        ModelNode out = new ModelNode().setEmptyObject();
        try (ModelControllerClient client = connect(controller)) {
            for (String pattern : WATCHED) {
                ModelNode op = operation("read-resource", address(pattern));
                op.get("include-defaults").set(false);
                op.get("include-runtime").set(false);
                ModelNode answer = client.execute(op);
                if (!"success".equals(answer.get("outcome").asString())) {
                    throw new IOException("lecture refusée : " + pattern);
                }
                for (ModelNode found : answer.get("result").asList()) {
                    List<Property> address = found.get("address").asPropertyList();
                    if (!SAMPLES.contains(address.getLast().getValue().asString())) {
                        ModelNode entry = out.get(path(address));
                        entry.get("address").set(found.get("address"));
                        entry.get("value").set(found.get("result"));
                    }
                }
            }
        }
        return out;
    }

    private static ModelNode operation(String name, ModelNode address) {
        ModelNode op = new ModelNode();
        op.get("operation").set(name);
        op.get("address").set(address);
        return op;
    }

    private static ModelNode address(String pattern) {
        ModelNode out = new ModelNode().setEmptyList();
        for (String part : pattern.substring(1).split("/")) {
            int equal = part.indexOf('=');
            out.add(part.substring(0, equal), part.substring(equal + 1));
        }
        return out;
    }

    private static String path(List<Property> address) {
        StringBuilder out = new StringBuilder();
        address.forEach(p -> out.append('/').append(p.getName()).append('=').append(p.getValue().asString()));
        return out.toString();
    }

    // ------------------------------------------------------------------------------------------------ reprise

    private static void restore(String controller, Path file, String onlyStore) throws IOException {
        ModelNode before = load(file);
        ModelNode now = read(controller);
        try (ModelControllerClient client = connect(controller)) {
            for (Property setting : before.asPropertyList()) {
                String path = setting.getName();
                boolean store = path.startsWith(STORE.substring(0, STORE.length() - 1));
                boolean property = path.startsWith(PROPERTY.substring(0, PROPERTY.length() - 1));
                boolean wanted = onlyStore == null ? store || property
                        : path.equals(STORE.substring(0, STORE.length() - 1) + onlyStore);
                if (!wanted || now.has(path)) {
                    continue;
                }
                ModelNode value = setting.getValue().get("value");
                if (store && value.hasDefined("relative-to")) {
                    throw new IOException(path + " : fichier rangé dans l'ancienne installation, à déplacer d'abord");
                }
                ModelNode op = operation("add", setting.getValue().get("address"));
                for (Property attribute : value.asPropertyList()) {
                    if (attribute.getValue().isDefined()) {
                        op.get(attribute.getName()).set(attribute.getValue());
                    }
                }
                // Le détail de la réponse peut citer la valeur : il n'est pas repris.
                if (!"success".equals(client.execute(op).get("outcome").asString())) {
                    throw new IOException("reprise refusée par WildFly : " + path);
                }
                before.get(path).get("kept").set(true);
                System.err.println("réglage propre au serveur repris : " + path);
            }
        }
        write(before, file);
    }

    // ------------------------------------------------------------------------------------------------ contrôle

    private static boolean compare(ModelNode before, ModelNode after) {
        boolean ok = true;
        for (Property setting : before.asPropertyList()) {
            String path = setting.getName();
            if (!after.has(path)) {
                System.err.println("réglage perdu : " + path);
                ok = false;
                continue;
            }
            ModelNode now = after.get(path).get("value");
            ModelNode old = setting.getValue().get("value");
            if (old.getType() != ModelType.OBJECT) {
                continue;
            }
            for (Property attribute : old.asPropertyList()) {
                String name = attribute.getName();
                String was = attribute.getValue().asString();
                if (!attribute.getValue().isDefined() || now.hasDefined(name) && now.get(name).asString().equals(was)) {
                    continue;
                }
                boolean http2 = name.equals("enable-http2") && was.equals("false");
                if (http2 || setting.getValue().has("kept")) {
                    System.err.println("réglage perdu : " + path + ", " + name);
                    ok = false;
                } else {
                    // Réglage du dépôt : sa valeur l'emporte, mais le changement n'est jamais silencieux.
                    System.err.println("valeur du dépôt appliquée, différente d'avant : " + path + ", " + name);
                }
            }
        }
        return ok;
    }

    // ------------------------------------------------------------------------------------------------ fichiers

    private static ModelNode load(Path file) throws IOException {
        ModelNode out = new ModelNode();
        try (DataInputStream in = new DataInputStream(Files.newInputStream(file))) {
            out.readExternal(in);
        }
        return out;
    }

    private static void write(ModelNode settings, Path file) throws IOException {
        Files.deleteIfExists(file);
        Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try (DataOutputStream out = new DataOutputStream(Files.newOutputStream(file))) {
            settings.writeExternal(out);
        }
    }
}
