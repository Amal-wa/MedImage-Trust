#!/usr/bin/env python3
"""Essai du contrôle de traçabilité : sur une copie du dépôt, chaque défaut provoqué doit faire échouer le contrôle, avec le
bon message, et le dépôt intact doit passer. Sans réseau ni dépendance. Usage : python3 scripts/ci/traceability-test.py"""
import csv
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import traceability as t  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
JAVA = "middleware/api/src/test/java/tn/medimagetrust/stego/StegoServiceTest.java"
METHOD = "tokenTransplantedOnAnotherImageFails"
MARKS = "middleware/api/src/test/java/tn/medimagetrust/pipeline/ObjectiveMarksTest.java"
RUNNER = "middleware/api/db/test/run.sh"
SPEC = "frontend/e2e/csp.spec.ts"
TITLE = "T-SEC-W01 en-têtes servis"
UNIT = "frontend/tests/unit/export.test.tsx"


def edit(old, new, path):
    def change(root):
        file = root / path
        text = file.read_text(encoding="utf-8")
        assert old in text, f"{old!r} absent de {path}"
        file.write_text(text.replace(old, new, 1), encoding="utf-8")
    return change


def row(req, **values):
    def change(root):
        file = root / t.CSV
        with open(file, encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        if values:
            next(r for r in rows if r["exigence"] == req).update(values)
        else:
            rows = [r for r in rows if r["exigence"] != req]
        with open(file, "w", encoding="utf-8", newline="") as f:
            out = csv.DictWriter(f, t.COLUMNS, lineterminator="\n")
            out.writeheader()
            out.writerows(rows)
    return change


def removed_method(root):
    file = root / JAVA
    text = file.read_text(encoding="utf-8")
    start = text.index(f"void {METHOD}(")
    file.write_text(text[:text.rindex("@Test", 0, start)] + text[text.index("\n    }\n", start) + 7:], encoding="utf-8")


def commented_method(root):
    file = root / JAVA
    text = file.read_text(encoding="utf-8")
    start = text.rindex("@Test", 0, text.index(f"void {METHOD}("))
    end = text.index("\n    }\n", start) + 7
    file.write_text(text[:start] + "/*" + text[start:end] + "*/" + text[end:], encoding="utf-8")


STATIC = [
    ("test Java supprimé", removed_method, "SEC-D01", "méthode de test introuvable"),
    ("test Java mis en commentaire", commented_method, "SEC-D01", "méthode de test introuvable"),
    ("test Java renommé", edit(f"void {METHOD}(", "void autreNom(", JAVA), "SEC-D01", "méthode de test introuvable"),
    ("test Java ignoré", edit(f"void {METHOD}(", f"@Disabled void {METHOD}(", JAVA), "SEC-D01", "test ignoré"),
    ("classe Java ignorée", edit("class StegoServiceTest", '@Disabled("x") class StegoServiceTest', JAVA), "SEC-D01",
     "test ignoré"),
    ("annotation de test retirée", edit(f"void {METHOD}(", f"void x() {{}}\n    void {METHOD}(", JAVA), "SEC-D01",
     "méthode de test introuvable"),
    ("fichier Java supprimé", lambda r: (r / JAVA).unlink(), "SEC-D01", "classe de test introuvable"),
    ("identifiant retiré du test", edit('@Tag("O4")', "", MARKS), "O4", "ne porte pas"),
    ("groupe plus lancé par la CI", edit("-Dgroups=objectifs", "-Dgroups=autre", t.CI), "O2", "jamais lancé par la CI"),
    ("scénario Playwright renommé", edit(TITLE, "T-SEC-W01 autre titre", SPEC), "SEC-W01", "test introuvable"),
    ("scénario Playwright ignoré", edit(f"test('{TITLE}", f"test.skip('{TITLE}", SPEC), "SEC-W01", "test ignoré"),
    ("scénario Playwright en commentaire", edit(f"test('{TITLE}", f"// test('{TITLE}", SPEC), "SEC-W01", "test introuvable"),
    ("test de la PWA ignoré", edit("it('sans attestation", "it.skip('sans attestation", UNIT), "SEC-M05", "test ignoré"),
    ("script SQL plus lancé", edit("003_api_business", "", RUNNER), "SEC06", "jamais lancé"),
    ("job de CI supprimé", edit("\n  gitleaks:\n", "\n  autre:\n", t.CI), "O7", "job introuvable"),
    ("ligne du CSV retirée", row("SEC09"), "SEC09", "absente du fichier"),
    ("ni test, ni écart, ni lot", row("NF01", test="", ecart="", lot=""), "NF01", "ni test, ni écart documenté, ni lot prévu"),
    ("prouvée sans test", row("O4", test=""), "O4", "sans aucun test"),
    ("partielle sans écart ni lot", row("SEC01", ecart="", lot=""), "SEC01", "sans écart documenté ni lot prévu"),
    ("écart non documenté", row("SEC09", ecart="oui"), "SEC09", "écart non documenté"),
    ("prouvée par une ligne qui ne l'est pas", row("BF09", etat="prouvé"), "BF09", "dite prouvée, mais SEC10"),
    ("identifiant inconnu dans le code", edit(f"void {METHOD}(", "void x() {} // SEC-" + f"Z99\n    void {METHOD}(", JAVA), "SEC-" + "Z99",
     "inconnu du dossier"),
]


def results(root, rows):
    """Résultats fictifs où tout ce qui est cité a réussi."""
    lines = []
    for r in rows:
        for item in filter(None, map(str.strip, r["test"].split("|"))):
            kind, _, ref = item.partition(":")
            if kind == "java":
                name, method = ref.split("#")
                lines.append(f"java\ttn.medimagetrust.{name}\t{method}\tok")
            elif kind in ("playwright", "vitest"):
                path, title = ref.split("::", 1)
                lines.append(f"{kind}\t{Path(path).name}\tgroupe › {title}\tok")
    folder = root / "resultats"
    folder.mkdir()
    (folder / "r.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, check=True,
                           capture_output=True).stdout.decode("utf-8").split("\0")
    keep = ("middleware/", "frontend/", "scripts/", ".github/", "tests/", t.GAPS)
    failed = 0

    def verdict(name, errors, req, message):
        nonlocal failed
        ok = any(r == req and message in m for r, m in errors) if req else not errors
        failed += not ok
        print(f"{'ok   ' if ok else 'ECHEC'} {name}" + ("" if ok else f" : {errors[:3]}"))

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / "base"
        for name in files:
            if name.startswith(keep) and (ROOT / name).is_file():
                (base / name).parent.mkdir(parents=True, exist_ok=True)
                # Fins de ligne LF : un poste Windows peut avoir des CRLF.
                data = (ROOT / name).read_bytes()
                (base / name).write_bytes(data.replace(b"\r\n", b"\n"))
        rows, errors = t.check(base)
        verdict("dépôt intact : le contrôle passe", errors, None, None)
        for name, change, req, message in STATIC:
            before = {p: (base / p).read_bytes() for p in (JAVA, MARKS, SPEC, UNIT, RUNNER, t.CI, t.CSV)}
            change(base)
            verdict(name, t.check(base, scan=message == "inconnu du dossier")[1], req, message)
            for path, data in before.items():
                (base / path).write_bytes(data)

        # Résultats d'exécution : ce que la lecture des sources ne voit pas.
        folder = results(base, rows)
        good = (folder / "r.tsv").read_text(encoding="utf-8")
        needs = {job: {"result": "success"} for job in ("build", "dependency-review", "gitleaks", "objectifs", "attack-bench",
                                                       "codeql", "e2e-iam", "sbom", "corpus")}
        verdict("tous les tests cités ont réussi : le contrôle passe", t.check(base, folder, needs, scan=False)[1], None, None)
        line = f"java\ttn.medimagetrust.stego.StegoServiceTest\t{METHOD}\tok"
        for name, new, message in (("test sauté à l'exécution", line[:-2] + "ignore", "ignoré à l'exécution"),
                                   ("test en échec", line[:-2] + "echec", "test en échec"),
                                   ("test qui n'a pas tourné", "", "absent des résultats")):
            assert line in good
            (folder / "r.tsv").write_text("\n".join(filter(None, good.replace(line, new).split("\n"))) + "\n", encoding="utf-8")
            verdict(name, t.check(base, folder, needs, scan=False)[1], "SEC-D01", message)
        (folder / "r.tsv").write_text(good, encoding="utf-8")
        skipped = needs | {"dependency-review": {"result": "skipped"}}
        verdict("revue des dépendances sautée hors pull request : admise", t.check(base, folder, skipped, "push", False)[1], None, None)
        verdict("revue des dépendances sautée sur une pull request", t.check(base, folder, skipped, "pull_request", False)[1], "O7",
                "job non réussi")
        broken = needs | {"gitleaks": {"result": "failure"}}
        verdict("job cité en échec", t.check(base, folder, broken, scan=False)[1], "O7", "job non réussi")
        shutil.rmtree(folder)
    print(f"{failed} essai(s) en échec" if failed else "TOUS LES ESSAIS DU CONTROLE DE TRACABILITE SONT PASSES")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
