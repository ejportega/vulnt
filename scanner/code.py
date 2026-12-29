"""Finds risky code with Semgrep's public security rules, and risky GitHub Actions workflows with zizmor, in the latest version of each repo."""
import collections, fnmatch, glob, json, os, re, subprocess
from collections import defaultdict
import yaml
from .keys import shown
from .repos import blame

LANGUAGES = {"py": "python", "js": "javascript", "jsx": "javascript", "mjs": "javascript", "cjs": "javascript", "ts": "typescript", "tsx": "typescript", "java": "java", "kt": "kotlin", "php": "php",
             "go": "go", "rb": "ruby", "cs": "csharp", "c": "c", "cpp": "cpp", "rs": "rust", "swift": "swift", "sh": "bash", "scala": "scala", "dart": "dart", "liquid": "liquid", "gd": "gdscript"}
SAME = {"ts": "typescript", "js": "javascript", "kt": "kotlin", "C#": "csharp", "py": "python"}

def choose_rules(folder, out, choices):
    """Writes the chosen security rules to one file and returns them."""
    keep, seen, confidence = [], set(), {c.upper() for c in choices["confidence"]}
    for f in sorted(glob.glob(f"{folder}/*/**/*.y*ml", recursive=True)):
        if ".test." in f or ".fixed." in f or "/generic/" in f or "/terraform/" in f:
            continue
        try:
            rules = (yaml.safe_load(open(f)) or {}).get("rules", [])
        except (yaml.YAMLError, AttributeError):
            continue
        for r in rules:
            m = r.get("metadata") or {}
            if (m.get("category") == "security" and str(m.get("confidence", "")).upper() in confidence and r["id"] not in seen
                    and (choices["audit_rules"] or "audit" not in (m.get("subcategory") or []))):
                seen.add(r["id"])
                keep.append(r)
    with open(out, "w") as f:
        yaml.safe_dump({"rules": keep}, f, allow_unicode=True, sort_keys=False, width=10**6)
    return keep

def semgrep_matches(home, ready, rules, tmp, choices, warn):
    """{(repo, rule): {(file, line)}} from Semgrep."""
    out = f"{tmp}/semgrep.json"
    p = subprocess.run(["semgrep", "scan", "--metrics", "off", "--disable-version-check", "--json", "--quiet", "--timeout", "20", "--max-target-bytes", "1000000",
                        "--config", rules, "--output", out, "--", *ready], cwd=home, capture_output=True, text=True, timeout=3600)
    if p.returncode:
        raise SystemExit("Semgrep failed, so the last results were kept:\n" + (p.stderr or p.stdout)[-1500:])
    report = json.load(open(out))
    os.remove(out)
    skipped = {e["path"] for e in report["errors"] if e.get("path", "").split("/")[0] in ready}
    if skipped:
        warn(f"Semgrep could not fully read {len(skipped)} file{'s' * (len(skipped) != 1)}, for example {min(skipped)}")
    spots = defaultdict(set)
    for x in report["results"]:
        r, f = x["path"].removeprefix("./").split("/", 1)
        rule, n = x["check_id"].split(".")[-1], x["start"]["line"]
        lines = open(f"{home}/{r}/{f}", errors="replace").read().splitlines()
        if any(fnmatch.fnmatch(f, s) for s in choices["skip_files"]) or any(s["rule"] == rule and re.search(s["line"], lines[n - 1]) for s in choices.get("skip_lines", [])):
            continue
        if re.fullmatch(r"[\s-]*run:\s*[|>][+-]?\s*", lines[n - 1]):  # a workflow script block: point at the line inside it that takes the input
            n = next((i for i in range(n, x["end"]["line"] + 1) if "${{" in lines[i - 1]), n)
        spots[(r, rule)].add((f, n))
    return spots

def workflow_matches(home, choices):
    """({(repo, rule): {(file, line)}}, {rule: what it looks for}) from zizmor, which reads GitHub Actions workflows."""
    p = subprocess.run(["zizmor", "--offline", "--no-exit-codes", "--quiet", "--format=json-v1", "."], cwd=home, capture_output=True, text=True, timeout=1800)
    if p.returncode == 3:
        return {}, {}  # no workflows at all
    if p.returncode:
        raise SystemExit("zizmor failed, so the last results were kept:\n" + p.stderr[-1500:])
    spots, says, confidence = defaultdict(set), {}, {c.upper() for c in choices["confidence"]}
    for x in json.loads(p.stdout):
        place = next(l for l in x["locations"] if l["symbolic"]["kind"] == "Primary")
        path = place["symbolic"]["key"].get("Local", {}).get("verbatim_path")
        if path and not x["ignored"] and x["determinations"]["confidence"].upper() in confidence:
            r, f = os.path.normpath(path).split("/", 1)
            spots[(r, x["ident"])].add((f, place["concrete"]["location"]["start_point"]["row"] + 1))
            says[x["ident"]] = {"says": x["desc"], "more": x["url"]}
    return spots, says

def rule_texts(rules):
    """What each Semgrep rule looks for, in its makers' words."""
    return {r["id"]: {"says": " ".join(r.get("message", "").split()), "more": next((u for u in (r.get("metadata") or {}).get("references") or [] if str(u).startswith("https://")), "")} for r in rules}

def merge(semgrep, zizmor):
    """{(repo, rule): (tool, places)}. When both tools flag exactly the same lines, that is one finding with both names."""
    found = {k: ("Semgrep", at) for k, at in semgrep.items()}
    for (r, rule), at in zizmor.items():
        same = next((k for k, (tool, there) in found.items() if k[0] == r and tool == "Semgrep" and there == at), None)
        if same:
            del found[same]
            found[(r, f"{same[1]} / {rule}")] = ("Semgrep, zizmor", at)
        else:
            found[(r, rule)] = ("zizmor", at)
    return found

def places(home, r, spots):
    """The line, commit and date for each (file, line)."""
    rows = []
    for f, n in sorted(spots):
        commit, date = blame(f"{home}/{r}", f).get(n, ("", ""))
        text = open(f"{home}/{r}/{f}", errors="replace").read().splitlines()[n - 1:n + 1]
        line = text[0] if text and len(text[0].strip()) >= 8 else " ".join(t.strip() for t in text)  # a bare "echo" says nothing without the line after it
        rows.append({"file": f, "line": n, "latest": True, "code": shown(line), "commit": commit, "date": date})
    return rows

def languages(files, rules):
    """One row per language: its files, the repos that use it, and how many rules read it."""
    reads = collections.Counter(lang for rule in rules for lang in {SAME.get(l, l) for l in rule["languages"]})
    types = defaultdict(lambda: {"files": 0, "repos": set()})
    for r, names in files.items():
        for f in names:
            lang = LANGUAGES.get(f.rsplit(".", 1)[-1].lower()) if "." in os.path.basename(f) else None
            if lang and "node_modules/" not in f:
                types[lang]["files"] += 1
                types[lang]["repos"].add(r)
    return sorted(({"type": t, "files": x["files"], "repos": len(x["repos"]), "rules": reads[t]} for t, x in types.items()), key=lambda x: (x["rules"], -x["files"]))
