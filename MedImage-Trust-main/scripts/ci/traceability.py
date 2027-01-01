#!/usr/bin/env python3
"""Contrôle « traçabilité » : chaque exigence du dossier a une preuve qui existe, qui tourne, ou un écart, ou un lot prévu.

Usage :
  traceability.py check [--root R] [--results DOSSIER]   contrôle tests/traceability.csv
  traceability.py collect --kind java|playwright|vitest --out FICHIER.tsv RAPPORT_JUNIT...

Sans --results : lecture des sources seulement (un test cité existe, porte l'identifiant de l'exigence, n'est pas
désactivé, son groupe est lancé par la CI). Avec --results : en plus, chaque test cité a tourné et réussi dans ce passage
de la CI ; les jobs cités ont réussi (variable NEEDS, toJSON(needs)). Un test sauté à l'exécution compte comme ignoré.

collect réduit un rapport JUnit à « type, fichier ou classe, nom, résultat ». Aucune sortie de test n'est recopiée : les
rapports du banc iam peuvent contenir des valeurs de comptes de test.

Colonnes du CSV : exigence, critere, test, etat, ecart, lot. Preuves, séparées par « | » :
  java:<paquet.Classe>#<méthode>      sous tn.medimagetrust ; @Tag de l'exigence sur la méthode ou la classe
  playwright:<fichier>::<titre>       identifiant dans le titre, dans un describe, ou en tag
  vitest:<fichier>::<titre>           identifiant dans le titre ou dans un describe
  sql:<fichier> et script:<fichier>   lancés par la CI, identifiant dans le fichier
  ci:<job>                            job de ci.yml
  exigence:<identifiant>              preuve portée par une autre ligne
"""
import argparse
import csv
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

CSV = "tests/traceability.csv"
GAPS = "docs/ecarts-specification.md"
CI = ".github/workflows/ci.yml"
COLUMNS = ["exigence", "critere", "test", "etat", "ecart", "lot"]
STATES = ["prouvé", "à prouver", "partiel", "absent", "contredit"]
LOTS = {str(n) for n in range(1, 9)}


def _ids(prefix, n, start=1):
    return [f"{prefix}{i:02d}" for i in range(start, n + 1)]


# Identifiants du dossier v2.6 : une ligne retirée du CSV fait échouer le contrôle. NF : contraintes du §9.
REQUIRED = ([f"O{i}" for i in range(1, 8)] + _ids("AC", 12) + _ids("SEC", 10) + _ids("SEC-D", 8) + _ids("SEC-M", 6)
            + _ids("SEC-F", 5) + _ids("SEC-W", 1) + _ids("SEC-P", 2) + _ids("SEC-K", 6) + _ids("SEC-C", 1)
            + _ids("SEC-R", 4) + _ids("SEC-A", 8) + _ids("RM", 9) + _ids("F", 14) + _ids("BF", 13) + _ids("NF", 3))


# ------------------------------------------------------------------------------------------------ lecture des sources

_TOKEN = re.compile(r'''"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*[\s\S]*?\*/''')
_TS_TOKEN = re.compile(r'''"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`|//[^\n]*|/\*[\s\S]*?\*/''')


def _blank(text, token, strings):
    """Commentaires remplacés par des espaces, et chaînes aussi si « strings » ; les positions ne changent pas."""
    def repl(m):
        s = m.group(0)
        if s.startswith(("//", "/*")) or strings:
            return re.sub(r"[^\n]", " ", s)
        return s
    return token.sub(repl, text)


def _annotations(masked, source, end):
    """Annotations et modificateurs qui précèdent la déclaration placée en « end »."""
    i, depth = end - 1, 0
    while i >= 0:
        c = masked[i]
        if c == ")":
            depth += 1
        elif c == "(":
            depth -= 1
        elif depth == 0 and c in ";{}":
            break
        i -= 1
    return source[i + 1:end]


IGNORED_JAVA = re.compile(r"@(?:[\w.]+\.)?(Disabled\w*|Enabled\w+|Ignore|ArchIgnore)\b")
TEST_JAVA = re.compile(r"@(?:[\w.]+\.)?(Test|ParameterizedTest|TestFactory|RepeatedTest)\b")


def _has_id(text, req):
    return re.search(r"(?<![A-Za-z0-9])" + re.escape(req) + r"(?![A-Za-z0-9])", text) is not None


class Repo:
    def __init__(self, root):
        self.root = Path(root)
        self.ci = self.read(CI)
        self.cd = self.read(".github/workflows/cd.yml")
        poms = "".join(p.read_text(encoding="utf-8") for p in self.root.glob("middleware/*/pom.xml"))
        self.excluded = {g for m in re.findall(r"<\w+\.excludedGroups>([^<]+)<", poms) for g in m.split(",")}
        self.launched = set(re.findall(r"-Dgroups=([\w-]+)", _yaml_code(self.ci)))

    def read(self, rel):
        path = self.root / rel
        return path.read_text(encoding="utf-8") if path.is_file() else ""

    def java(self, ref, req):
        if not re.fullmatch(r"[\w.]+#\w+", ref):
            return "référence mal formée"
        name, method = ref.split("#")
        rel = "src/test/java/tn/medimagetrust/" + name.replace(".", "/") + ".java"
        files = list(self.root.glob("middleware/*/" + rel))
        if len(files) != 1:
            return "classe de test introuvable"
        source = _blank(files[0].read_text(encoding="utf-8"), _TOKEN, False)
        masked = _blank(source, _TOKEN, True)
        cls = re.search(r"\bclass\s+" + re.escape(name.split(".")[-1]) + r"\b", masked)
        if cls is None:
            return "classe de test introuvable"
        on_class = _annotations(masked, source, cls.start())
        found = [a for m in re.finditer(r"\b(?:void|[\w.]+(?:<[^;{}()]*>)?)\s+" + re.escape(method) + r"\s*\(", masked)
                 if TEST_JAVA.search(a := _annotations(masked, source, m.start()))]
        if not found:
            return "méthode de test introuvable"
        both = on_class + found[0]
        if IGNORED_JAVA.search(both):
            return "test ignoré"
        tags = set(re.findall(r'@(?:[\w.]+\.)?Tag\(\s*"([^"]+)"\s*\)', both))
        if req not in tags:
            return f'le test ne porte pas @Tag("{req}")'
        for group in tags & self.excluded:
            if group not in self.launched:
                return f"groupe « {group} » jamais lancé par la CI"
        return None

    def typescript(self, ref, req):
        if "::" not in ref:
            return "référence mal formée"
        rel, title = ref.split("::", 1)
        text = self.read(rel)
        if not text:
            return "fichier de test introuvable"
        source = _blank(text, _TS_TOKEN, False)
        call = re.compile(r"\b(?:test|it)((?:\.\w+)*)\(\s*(['\"`])" + re.escape(title) + r"\2")
        m = call.search(source)
        if m is None:
            return "test introuvable"
        if m.group(1) or re.search(r"\.(?:skip|fixme|todo|only)\b(?=\s*\(\s*['\"`])", source):
            return "test ignoré, ou fichier avec skip, fixme, todo ou only"
        before = source[:m.start()]
        indent = len(before) - len(before.rstrip(" ")) if before.endswith(" ") else 0
        groups = [d.group(3) for d in re.finditer(r"(?m)^( *)(?:test\.)?describe(?:\.serial)?\(\s*(['\"`])(.*?)\2", before)
                  if len(d.group(1)) < indent]
        options = re.match(r"\s*,\s*\{[^}]*\}", source[m.end():])
        if not _has_id(title + " " + (groups[-1] if groups else "") + " " + (options.group(0) if options else ""), req):
            return f"le test ne porte pas l'identifiant {req}"
        return None

    def launched_file(self, ref, req, kind):
        text = self.read(ref)
        if not text:
            return "fichier introuvable"
        if not _has_id(text, req):
            return f"le fichier ne porte pas l'identifiant {req}"
        if kind == "sql":
            stem = Path(ref).name.removesuffix("_test.sql")
            runner = str(Path(ref).parent / "run.sh").replace("\\", "/")
            if stem not in _shell_code(self.read(runner)) or runner not in _yaml_code(self.ci):
                return "script SQL jamais lancé par la CI"
        elif ref not in _yaml_code(self.ci) + _yaml_code(self.cd):
            return "script jamais lancé par la CI"
        return None

    def job(self, ref):
        return None if re.search(rf"(?m)^  {re.escape(ref)}:\s*$", self.ci) else "job introuvable dans ci.yml"

    def unknown_ids(self):
        """Identifiants d'exigence cités dans le code ou les tests et absents du dossier."""
        known, out = set(REQUIRED), set()
        for top in ("middleware", "frontend", "scripts", ".github"):
            for path in (self.root / top).rglob("*"):
                parts = set(path.relative_to(self.root).parts)
                if parts & {"target", "node_modules", "dist", "playwright-report", "test-results"} or not path.is_file():
                    continue
                if path.suffix not in {".java", ".ts", ".tsx", ".sql", ".sh", ".yml", ".yaml", ".py", ".cli"}:
                    continue
                for found in re.findall(r"\bSEC(?:\d{2}|-[A-Z]\d{2})\b", path.read_text(encoding="utf-8", errors="replace")):
                    if found not in known:
                        out.add((found, str(path.relative_to(self.root)).replace("\\", "/")))
        return sorted(out)


def _yaml_code(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


_shell_code = _yaml_code


# ------------------------------------------------------------------------------------------------ résultats d'exécution

def collect(kind, out, patterns):
    rows = []
    for pattern in patterns:
        for name in sorted(glob.glob(pattern, recursive=True)):
            for case in ET.parse(name).getroot().iter("testcase"):
                tags = {child.tag for child in case}
                status = "echec" if tags & {"failure", "error"} else "ignore" if "skipped" in tags else "ok"
                owner, title = case.get("classname", ""), case.get("name", "")
                if kind == "java":
                    title = re.match(r"\w*", title).group(0)
                else:
                    owner = owner.replace("\\", "/").split("/")[-1]
                rows.append("\t".join([kind, owner, re.sub(r"\s+", " ", title).strip(), status]))
    if not rows:
        sys.exit("aucun résultat de test trouvé")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(rows)} résultats de test écrits")


def load_results(folder):
    out = {}
    for path in sorted(Path(folder).rglob("*.tsv")):
        for line in path.read_text(encoding="utf-8").splitlines():
            kind, owner, title, status = line.split("\t")
            out.setdefault((kind, owner), []).append((title, status))
    return out


def ran(kind, ref, results):
    if kind == "java":
        name, title = ref.split("#")
        cases = [s for t, s in results.get((kind, "tn.medimagetrust." + name), []) if t == title]
    else:
        rel, title = ref.split("::", 1)
        title = re.sub(r"\s+", " ", title).strip()
        cases = [s for t, s in results.get((kind, rel.split("/")[-1]), [])
                 if t == title or t.endswith(("› " + title, "> " + title))]
    if not cases:
        return "test absent des résultats de ce passage"
    if "echec" in cases:
        return "test en échec"
    return "test ignoré à l'exécution" if "ignore" in cases else None


def job_result(repo, job, needs, event):
    result = needs.get(job, {}).get("result")
    if result == "success":
        return None
    block = re.search(rf"(?ms)^  {re.escape(job)}:\s*$(.*?)(?=^  [\w-]+:\s*$|\Z)", repo.ci)
    if result == "skipped" and event != "pull_request" and "if: github.event_name == 'pull_request'" in block.group(1):
        return None  # contrôle propre aux pull requests
    return f"job non réussi ({result or 'absent de needs'})"


# ------------------------------------------------------------------------------------------------ contrôle

def check(root, results_dir=None, needs=None, event="", scan=True):
    """Rend (lignes du CSV, erreurs). Une erreur est un couple (exigence, message). scan : cherche aussi, dans tout le code,
    les identifiants inconnus du dossier."""
    repo, errors = Repo(root), []
    with open(Path(root) / CSV, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    if reader.fieldnames != COLUMNS:
        return rows, [("-", "colonnes attendues : " + ", ".join(COLUMNS))]
    results = load_results(results_dir) if results_dir else None
    gaps = repo.read(GAPS)
    by_id = {}
    for row in rows:
        req = row["exigence"]
        if req in by_id:
            errors.append((req, "ligne en double"))
        by_id[req] = row
    errors += [(r, "exigence du dossier absente du fichier") for r in REQUIRED if r not in by_id]
    errors += [(r, "identifiant inconnu du dossier") for r in by_id if r not in REQUIRED]
    errors += [(r, f"cité dans {path}, inconnu du dossier") for r, path in (repo.unknown_ids() if scan else [])]

    for req, row in by_id.items():
        state, lot = row["etat"], row["lot"]
        evidence = [e.strip() for e in row["test"].split("|") if e.strip()]
        if None in row or None in row.values() or not row["critere"].strip():
            errors.append((req, "ligne incomplète"))
            continue
        if state not in STATES:
            errors.append((req, f"état inconnu : {state}"))
        if row["ecart"] not in ("", "oui"):
            errors.append((req, "écart : « oui » ou vide"))
        if row["ecart"] == "oui" and not _has_id(gaps, req):
            errors.append((req, f"écart non documenté dans {GAPS}"))
        if lot and lot not in LOTS:
            errors.append((req, f"lot inconnu : {lot}"))
        if state == "prouvé" and not evidence:
            errors.append((req, "dite prouvée, sans aucun test"))
        if not evidence and row["ecart"] != "oui" and not lot:
            errors.append((req, "ni test, ni écart documenté, ni lot prévu"))
        if state in STATES[1:] and row["ecart"] != "oui" and not lot:
            errors.append((req, f"« {state} » sans écart documenté ni lot prévu"))
        for item in evidence:
            kind, _, ref = item.partition(":")
            problem = None
            if kind == "java":
                problem = repo.java(ref, req)
            elif kind in ("playwright", "vitest"):
                problem = repo.typescript(ref, req)
            elif kind in ("sql", "script"):
                problem = repo.launched_file(ref, req, kind)
            elif kind == "ci":
                problem = repo.job(ref)
                if problem is None and needs is not None:
                    problem = job_result(repo, ref, needs, event)
            elif kind == "exigence":
                other = by_id.get(ref)
                if other is None or ref == req:
                    problem = "exigence citée introuvable"
                elif other["test"].find("exigence:") >= 0:
                    problem = "l'exigence citée ne porte pas ses propres tests"
                elif not other["test"].strip() and state == "prouvé":
                    problem = "l'exigence citée n'a aucun test"
                elif state == "prouvé" and other["etat"] != "prouvé":
                    problem = f"dite prouvée, mais {ref} est « {other['etat']} »"
            else:
                problem = "type de preuve inconnu"
            if problem is None and results is not None and kind in ("java", "playwright", "vitest"):
                problem = ran(kind, ref, results)
            if problem:
                errors.append((req, f"{item} : {problem}"))
    return rows, errors


def summary(rows, errors):
    count = {s: sum(r["etat"] == s for r in rows) for s in STATES}
    out = ["## Traçabilité", "", f"{len(rows)} exigences, {len(errors)} défaut(s).", "",
           "| État | Nombre |", "|---|---|"] + [f"| {s} | {n} |" for s, n in count.items()]
    out += ["", "| Exigence | Critère | État | Preuves | Écart | Lot |", "|---|---|---|---|---|---|"]
    for r in rows:
        n = len([e for e in (r["test"] or "").split("|") if e.strip()])
        out.append(f"| {r['exigence']} | {r['critere']} | {r['etat']} | {n} | {r['ecart']} | {r['lot']} |")
    return "\n".join(out) + "\n"


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    c.add_argument("--results")
    g = sub.add_parser("collect")
    g.add_argument("--kind", choices=["java", "playwright", "vitest"], required=True)
    g.add_argument("--out", required=True)
    g.add_argument("reports", nargs="+")
    a = parser.parse_args()
    if a.command == "collect":
        collect(a.kind, a.out, a.reports)
        return 0
    needs = json.loads(os.environ["NEEDS"]) if a.results and os.environ.get("NEEDS") else None
    rows, errors = check(a.root, a.results, needs, os.environ.get("GITHUB_EVENT_NAME", ""))
    for req, message in errors:
        print(f"::error::traçabilité, {req} : {message}")
    text = summary(rows, errors)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)
    print(text.split("\n| Exigence")[0])
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
