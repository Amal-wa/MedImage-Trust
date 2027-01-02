#!/usr/bin/env python3
"""Contrôle de ce qui est livré sur le serveur (dossier écrit par assemble-release.sh).

Échec (code 1) si la livraison contient :
  - scripts/ci, scripts/dev, scripts/corpus ou scripts/wildfly/fournis ;
  - une classe de test : compilée depuis un src/test/java du dépôt, ou nommée InMemory…, …Test, …Tests, …IT, …Bench ;
  - une bibliothèque de test (JUnit, ArchUnit, Testcontainers…) ou un jar de tests (-tests.jar).
Les WAR et les jars sont ouverts, jars contenus dans un WAR compris. Une livraison sans WAR d'api ou d'iam est refusée :
un contrôle qui n'a rien lu ne prouve rien.

Usage : scripts/ci/check-release.py <dossier>
"""
import io
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN = ("scripts/ci", "scripts/dev", "scripts/corpus", "scripts/wildfly/fournis")
WARS = ("middleware/api/target/api-1.0.war", "middleware/iam/target/iam-1.0.war")
OURS = "tn/medimagetrust/"
TEST_NAME = re.compile(r"(?:^|\$)InMemory|(?:Test|Tests|IT|Bench)(?:\$|$)")
TEST_LIBRARY = re.compile(r"junit|archunit|testcontainers|opentest4j|apiguardian|mockito|snakeyaml|-tests\.jar$")


def test_sources(root):
    """Classes des sources de test du dépôt, sous la forme tn/medimagetrust/…/Nom."""
    found = set()
    for base in sorted(root.glob("middleware/*/src/test/java")):
        found.update(p.relative_to(base).with_suffix("").as_posix() for p in base.rglob("*.java"))
    return found


def check(release, root=ROOT):
    """Problèmes trouvés (un par ligne) et nombre de classes du projet lues."""
    tests = test_sources(root)
    if not tests:
        return ["aucune source de test trouvée dans le dépôt : contrôle impossible"], 0
    problems = [f"dossier interdit : {d}" for d in FORBIDDEN if (release / d).exists()]
    problems += [f"absent : {war}" for war in WARS if not (release / war).is_file()]
    classes = 0

    def name(path, where):
        nonlocal classes
        if path.endswith(".class") and OURS in path:
            classes += 1
            full = path[path.index(OURS):-len(".class")]
            if full.split("$")[0] in tests or TEST_NAME.search(full.rsplit("/", 1)[-1]):
                problems.append(f"classe de test : {full} dans {where}")
        elif path.endswith(".jar") and TEST_LIBRARY.search(path.rsplit("/", 1)[-1]):
            problems.append(f"bibliothèque de test : {path} dans {where}")

    def archive(data, where):
        with zipfile.ZipFile(data) as z:
            for entry in z.namelist():
                name(entry, where)
                if entry.endswith(".jar"):
                    archive(io.BytesIO(z.read(entry)), f"{where} › {entry}")

    for path in sorted(p for p in release.rglob("*") if p.is_file()):
        rel = path.relative_to(release).as_posix()
        name(rel, "la livraison")
        if path.suffix in {".war", ".jar"}:
            try:
                archive(path, rel)
            except zipfile.BadZipFile:
                problems.append(f"archive illisible : {rel}")
    if classes == 0:
        problems.append("aucune classe du projet lue : contrôle impossible")
    return problems, classes


def main():
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_dir():
        sys.exit("usage : check-release.py <dossier de la livraison>")
    release = Path(sys.argv[1])
    problems, classes = check(release)
    for problem in problems:
        print(f"::error title=livraison::{problem}")
    files = sum(1 for p in release.rglob("*") if p.is_file())
    print(f"livraison : {files} fichiers, {classes} classes du projet lues, {len(problems)} problème(s)")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
