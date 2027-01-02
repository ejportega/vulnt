"""Measures the risky code check with the rules and settings that a scan uses: on the OWASP Benchmark, or on the apps of RealVuln in one language.
Run: .venv/bin/python tests/benchmark.py             Downloads about 250 MB into work/benchmark, and takes a few minutes.
     .venv/bin/python tests/benchmark.py java        Or python. Downloads up to 2 GB into work/realvuln. Python takes a few minutes, and Java more than ten."""
import collections, csv, json, os, re, sys, tomllib
from concurrent.futures import ThreadPoolExecutor
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ["PATH"] = f"{ROOT}/.venv/bin:{os.environ['PATH']}"
from scanner import code, repos

SETS = {"BenchmarkJava": "expectedresults-1.2.csv", "BenchmarkPython": "expectedresults-0.1.csv"}
# A rule counts for a case when its CWE is the one that the case is about, or a close relative
NEAR = {22: {22, 23, 73}, 78: {78, 77, 88}, 89: {89, 915, 564}, 94: {94, 95, 96}, 327: {327, 326, 328}, 328: {327, 328, 916}, 330: {330, 338}, 611: {611, 776}, 614: {614, 1004}}

def prepare(home):
    """(the settings, {rule: the numbers of its CWEs}), with the rules in home"""
    os.makedirs(home, exist_ok=True)
    choices = tomllib.load(open(f"{ROOT}/vulnt.toml", "rb"))["code"]
    semgrep_rules, _, python_rules = repos.fetch_rules(f"{ROOT}/work", print)
    rules = code.choose_rules((semgrep_rules, python_rules), f"{home}/rules.yml", choices)
    return choices, {r["id"]: {int(n) for n in re.findall(r"CWE-(\d+)", str((r.get("metadata") or {}).get("cwe")))} for r in rules}

def at(label, file, line):
    """Whether a line is at most 10 lines from a labelled hole, which is how RealVuln counts."""
    return any(p["file"] == file and p["start_line"] - 10 <= line <= (p["end_line"] or p["start_line"]) + 10 for p in [{"file": label["file"], **label["location"]}, *label.get("acceptable_locations", [])])

def real_apps(language):
    home, labels = f"{ROOT}/work/realvuln/apps", f"{ROOT}/work/realvuln/labels"
    choices, cwe = prepare(home)
    if not os.path.isdir(labels):
        for args in (("clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", "https://github.com/kolega-ai/Real-Vuln-Benchmark", labels), ("-C", labels, "sparse-checkout", "set", "ground-truth")):
            if repos.run(*args).returncode:
                sys.exit("RealVuln could not be downloaded")
    with open(f"{labels}/benchmark-manifest.json") as f:
        apps = {name: a for name, a in json.load(f)["repos"].items() if a["language"] == language}
    def fetch(name):
        folder, a = f"{home}/{name}", apps[name]
        if not os.path.isdir(folder):
            repos.run("init", "-q", folder)
            repos.run("-C", folder, "config", "core.symlinks", "false")  # so a repo can't point the scan at files outside its own folder
        if repos.run("-C", folder, "rev-parse", "-q", "--verify", "HEAD").returncode and (repos.run("-C", folder, "fetch", "-q", "--depth", "1", a["repo_url"], a["commit_sha"]).returncode or repos.run("-C", folder, "checkout", "-q", "FETCH_HEAD").returncode):
            sys.exit(f"{name} could not be downloaded")
        code.own_ignores(home, name, repos.files_in(folder), choices["skip_folders"])
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(fetch, apps))
    spots, _ = code.semgrep_matches(home, list(apps), f"{home}/rules.yml", set(cwe), home, choices, print, lambda r, why: sys.exit(why))
    flagged = collections.defaultdict(lambda: collections.defaultdict(set))  # {app: {(file, line): CWEs}}
    for (name, rule), places in spots.items():
        for place in places:
            flagged[name][place] |= cwe.get(rule, set())
    count = collections.defaultdict(collections.Counter)
    for name, a in apps.items():
        with open(f"{labels}/ground-truth/{name}/ground-truth.json") as f:
            found = json.load(f)["findings"]
        unsure = [x for x in found if x.get("scoring") == "non_scoring"]  # RealVuln leaves these out
        holes = [x for x in found if x["is_vulnerable"] and x not in unsure]
        same = lambda x, place: at(x, *place) and any(f"CWE-{n}" in x["acceptable_cwes"] for n in flagged[name][place])
        right = sum(any(same(x, p) for x in holes) for p in flagged[name])
        left_out = sum(any(at(x, *p) for x in unsure) and not any(at(x, *p) for x in holes) for p in flagged[name])
        for k in (a["authorship"].replace("_", " "), "all"):
            count[k].update(apps=1, holes=len(holes), found=sum(any(same(x, p) for p in flagged[name]) for x in holes), right=right, flagged=len(flagged[name]) - left_out)
    print(f"\nRealVuln, {language}\n  {'apps':<20}holes found    flagged lines at a hole of that kind")
    for k, c in sorted(count.items(), key=lambda x: (x[0] == "all", x[0])):
        print(f"  {c['apps']:>3} {k:<16}{c['found']:>4} of {c['holes']:<6} {c['right']:>4} of {c['flagged']}")

def main():
    home = f"{ROOT}/work/benchmark"
    choices, cwe = prepare(home)
    for name in SETS:
        if not os.path.isdir(f"{home}/{name}") and repos.run("clone", "-q", "--depth", "1", f"https://github.com/OWASP-Benchmark/{name}", f"{home}/{name}").returncode:
            sys.exit(f"{name} could not be downloaded")
    for name, answers in SETS.items():
        code.own_ignores(home, name, repos.files_in(f"{home}/{name}"), choices["skip_folders"])
        spots, _ = code.semgrep_matches(home, [name], f"{home}/rules.yml", set(cwe), home, choices, print, lambda r, why: sys.exit(why))
        said = collections.defaultdict(set)
        for (_, rule), at in spots.items():
            for file, _ in at:
                if m := re.search(r"BenchmarkTest\d+", file):
                    said[m[0]] |= cwe.get(rule, set())
        count = collections.defaultdict(collections.Counter)
        for case, kind, real, number, *_ in csv.reader(l for l in open(f"{home}/{name}/{answers}") if not l.startswith("#")):
            hit = bool(said[case] & NEAR.get(int(number), {int(number)}))
            for k in (kind, "all"):
                count[k][real == "true", hit] += 1
        print(f"\n{name}\n  {'kind':<16}holes found   safe cases flagged")
        for kind, c in sorted(count.items(), key=lambda x: (x[0] == "all", x[0])):
            holes, safe = c[True, True] + c[True, False], c[False, True] + c[False, False]
            print(f"  {kind:<16}{c[True, True]:>4} of {holes:<5}  {c[False, True]:>4} of {safe}")

if __name__ == "__main__":
    real_apps(sys.argv[1]) if sys.argv[1:] else main()
