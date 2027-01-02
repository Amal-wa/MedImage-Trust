#!/usr/bin/env python3
"""Essai de check-release.py : une livraison saine est acceptée, chaque défaut ajouté seul la fait refuser.

Usage : scripts/ci/check-release-test.py   (sans réseau ni construction, quelques secondes)
"""
import importlib.util
import io
import sys
import tempfile
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_release", HERE / "check-release.py")
check_release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_release)

API, IAM = check_release.WARS
P = "WEB-INF/classes/tn/medimagetrust/"
CORE = "WEB-INF/lib/medimage-core-0.1.0-SNAPSHOT.jar"


def jar(*names):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        for n in names:
            z.writestr(n, jar() if n.endswith(".jar") else b"")
    return data.getvalue()


def war(*extra, core=()):
    data = io.BytesIO(jar(P + "api/rest/HealthResource.class", P + "audit/AuditLog$1.class", *extra))
    with zipfile.ZipFile(data, "a") as z:
        z.writestr(CORE, jar("tn/medimagetrust/common/log/SafeLog.class", *core))
    return data.getvalue()


# Défaut ajouté (chemin → contenu ; None : fichier retiré), et texte attendu dans le refus.
CASES = [
    ("scripts/ci", {"scripts/ci/essai.sh": b""}, "dossier interdit : scripts/ci"),
    ("scripts/dev", {"scripts/dev/iam-keys.sh": b""}, "dossier interdit : scripts/dev"),
    ("scripts/corpus", {"scripts/corpus/fetch-corpus.sh": b""}, "dossier interdit : scripts/corpus"),
    ("scripts/wildfly/fournis", {"scripts/wildfly/fournis/add-api.cli": b""}, "dossier interdit : scripts/wildfly/fournis"),
    ("doublure en mémoire", {API: war(P + "audit/InMemoryAuditStore.class")}, "classe de test"),
    ("doublure imbriquée, nom inconnu", {API: war(P + "audit/Outils$InMemoryInconnu.class")}, "classe de test"),
    ("source de test sans nom particulier", {API: war(P + "bench/Corpus.class")}, "classe de test"),
    ("classe interne d'une source de test", {IAM: war(P + "iam/testsupport/IamFixture$TestAccount.class")}, "classe de test"),
    ("classe de test dans un jar du WAR", {IAM: war(core=["tn/medimagetrust/common/log/SafeLogTest.class"])}, "classe de test"),
    ("bibliothèque de test dans un WAR", {API: war("WEB-INF/lib/junit-jupiter-api-6.1.3.jar")}, "bibliothèque de test"),
    ("jar de tests", {"middleware/db/target/db-migrate-tests.jar": jar()}, "bibliothèque de test"),
    ("JUnit dans cli-lib", {"middleware/iam/target/cli-lib/junit-jupiter-api-6.1.3.jar": jar()}, "bibliothèque de test"),
    ("WAR illisible", {API: b"abc"}, "archive illisible"),
    ("WAR d'iam absent", {IAM: None}, "absent : " + IAM),
]


def run(changes):
    files = {API: war(), IAM: war(), "scripts/deploy.sh": b"", "scripts/wildfly/fournis.sha256": b"",
             "middleware/iam/target/cli-lib/hibernate-core-7.4.13.Final.jar": jar("org/hibernate/Session.class")}
    files.update(changes)
    with tempfile.TemporaryDirectory() as tmp:
        for name, content in files.items():
            if content is not None:
                path = Path(tmp, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
        return check_release.check(Path(tmp))[0]


def main():
    failed = 0
    for label, changes, expected in [("livraison saine", {}, None), *CASES]:
        problems = run(changes)
        ok = not problems if expected is None else len(problems) == 1 and expected in problems[0]
        failed += not ok
        print(f"{'OK' if ok else 'ECHEC'} : {label} → {problems or 'acceptée'}")
    sys.exit(f"{failed} essai(s) en échec" if failed else 0)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
