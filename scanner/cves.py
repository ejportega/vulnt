"""Packages and their known vulnerabilities. OSV-Scanner reads the package files as they are now, as each update would leave them, and as they were before."""
import collections, datetime, html, json, os, re, subprocess
from .repos import git
from .tree import ways_in

plain = lambda text: re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", html.unescape(text).replace("\u200b", "").replace("`", "")).strip()

def osv_scanner(work, folders, warn):
    """Every package in these folders. The vulnerability lists are downloaded and compared here, so nothing about your code is sent."""
    out = f"{work}/tmp/osv.json"
    args = ["osv-scanner", "scan", "source", "--recursive", "--no-ignore", "--no-resolve", "--all-packages", "--offline-vulnerabilities", "--format", "json", "--output-file", out]
    env = {**os.environ, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": f"{work}/osv"}
    for extra in (["--download-offline-databases"], []):  # the second try uses the lists from the last run
        if os.path.exists(out):
            os.remove(out)
        p = subprocess.run([*args, *extra, *folders], cwd=work, env=env, capture_output=True, text=True, timeout=1800)
        if p.returncode == 128:
            return []  # no package files at all
        if p.returncode in (0, 1) and os.path.exists(out):
            if not extra:
                warn("The newest vulnerability lists could not be downloaded, so the last ones were used")
            return json.load(open(out))["results"] or []
    raise SystemExit("OSV-Scanner failed, so the last results were kept:\n" + p.stderr[-1500:])

def number(version):
    return [int(n) for n in re.findall(r"\d+", version.split("+")[0])]

def fixed_in(records, package):
    """The first version without the hole, from the range that the version in use falls in; '' when there is none yet."""
    fixes = []
    for a in (a for r in records for a in r.get("affected", []) if a.get("package", {}).get("name", "").lower() == package["name"].lower()):
        for events in (r["events"] for r in a.get("ranges", []) if r["type"] != "GIT"):
            start = "0"
            for e in events:
                start = e.get("introduced", start)
                if "fixed" in e and number(start) <= number(package["version"]) < number(e["fixed"]):
                    fixes.append(e["fixed"])
    return max(fixes, key=number, default="")

def words(score):
    return "" if score is None else "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"

def link(i):
    return f"https://nvd.nist.gov/vuln/detail/{i}" if i.startswith("CVE-") else f"https://github.com/advisories/{i}" if i.startswith("GHSA-") else f"https://osv.dev/vulnerability/{i}"

def main_id(ids):
    """The id people know best. MAL marks a package that is itself malicious, so it goes first."""
    return min(ids, key=lambda i: ({"MAL": 0, "CVE": 1, "GHSA": 2}.get(i.split("-")[0], 3), i))

READ = re.compile(r"(^|/)(bun\.lock|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|uv\.lock|poetry\.lock|pdm\.lock|Pipfile\.lock|composer\.lock|Gemfile\.lock|go\.mod|Cargo\.lock|requirements[^/]*\.txt|pom\.xml)$")

def copy_package_files(folder, tree, to):
    """The package files of any commit or trial merge, written where OSV-Scanner can read them."""
    for f in git(folder, "ls-tree", "-r", "-z", "--name-only", tree).split("\0"):
        if READ.search(f) and "node_modules/" not in f:
            os.makedirs(os.path.dirname(f"{to}/{f}"), exist_ok=True)
            with open(f"{to}/{f}", "w") as out:
                out.write(git(folder, "show", f"{tree}:{f}"))

def thin_out(days, today, most=60):
    """The last year only, starting from how the repo was then. A repo that changes on more days than this keeps one a month."""
    start = (today - datetime.timedelta(365)).isoformat()
    old, kept = [d for d in days if d < start], [d for d in days if d >= start]
    if len(kept) > most:
        kept = list({d[:7]: d for d in sorted(kept)}.values())
    return ({start: days[max(old)]} if old else {}) | {d: days[d] for d in kept}

def days_changed(folder, today):
    """{day: the last commit of that day} for the days on which the package files changed."""
    log = git(folder, "log", "--first-parent", "--reverse", "--format=commit %H %cs", "--name-only", "HEAD")
    days, commit, day = {}, "", ""
    for l in log.splitlines():
        if m := re.fullmatch(r"commit ([0-9a-f]{40}) (\S+)", l):
            commit, day = m.groups()
        elif READ.search(l):
            days[day] = commit
    return thin_out(days, today)

def by_place(results, work):
    """({place: {(name, version)}}, {place: {(package, version, id): hole}}), where a place is a folder such as repos/<name>."""
    packages, found, work = collections.defaultdict(set), collections.defaultdict(dict), os.path.realpath(work)
    for source in results:
        *place, f = os.path.relpath(source["source"]["path"], work).split("/", 2)
        place = "/".join(place)
        for x in source["packages"]:
            p = {"version": "", **x["package"]}
            packages[place].add((p["name"], p["version"]))
            records = {v["id"]: v for v in x.get("vulnerabilities", [])}
            for g in x.get("groups", []):
                ids = sorted({*g["ids"], *g.get("aliases", [])})
                name, mine = main_id(ids), [records[i] for i in g["ids"] if i in records]
                score = float(g["max_severity"]) if g.get("max_severity") else None
                said = next((s.capitalize().replace("Moderate", "Medium") for v in mine if isinstance(s := (v.get("database_specific") or {}).get("severity"), str)), "")
                row = found[place].setdefault((p["name"], p["version"], name), {"package": p["name"], "version": p["version"], "fixed_in": fixed_in(mine, p), "cve": name, "ids": ids, "score": score,
                    "severity": "Critical" if name.startswith("MAL-") else words(score) or said or "Unknown", "title": plain(next((v["summary"] for v in sorted(mine, key=lambda v: not v["id"].startswith("GHSA-")) if v.get("summary")), "")),
                    "link": link(name), "files": [], "way": [], "development": False, "update": ""})
                if f not in row["files"]:
                    row["files"].append(f)
    return packages, found

def explain(holes, folder):
    """Adds how each vulnerable package got into the repo."""
    ways = {}
    for h in holes:
        for f in h["files"]:
            if f not in ways:
                ways[f] = ways_in(f"{folder}/{f}")
        known = [ways[f][(h["package"], h["version"])] for f in h["files"] if (h["package"], h["version"]) in ways[f]]
        if known:
            h["way"], _ = min(known, key=lambda k: (k[1], len(k[0])))
            h["development"] = len(known) == len(h["files"]) and all(dev for _, dev in known)

LEVELS = ("Critical", "High", "Medium", "Low", "Unknown")

def history(days, found, now, today):
    """One row per day: how many known holes the active repos had, judged by what is known today."""
    rows, state = [], {}
    for day in sorted({d for r in days for d in days[r]} | {today}):
        for r in days:
            if day in days[r]:
                state[r] = found.get(f"trial/day~{r}~{day}", {})
        if day == today:
            state = {r: now.get(r, []) for r in days}
        n = collections.Counter(h["severity"] for holes in state.values() for h in (holes.values() if isinstance(holes, dict) else holes))
        rows.append({"day": day, "total": sum(n.values()), **{l.lower(): n[l] for l in LEVELS}})
    return rows

NOTE = re.compile(r"^### (?:(.+)\n)?(\[?[A-Z]{2,}-[^\n]+)\n\n<details>\n<summary>More information", re.M)

def in_pull_request(body):
    """[(ids, title, score, severity)] for the holes that Renovate describes in a security pull request."""
    heads, found = list(NOTE.finditer(body)), []
    for h, after in zip(heads, heads[1:] + [None]):
        text = body[h.end():after.start() if after else len(body)]
        ends = re.match(r"- CVSS Score: (\d+(?:\.\d+)?)(?: / 10 \((\w+)\))?|(\w+)", text.rpartition("#### Severity\n")[2])
        ids = set(re.findall(r"\b((?:CVE|GHSA|PYSEC|MAL|RUSTSEC|GO|OSV)-[\w-]+)", re.sub(r"\]\([^)]*\)", "]", h[2])))
        found.append((ids, plain(h[1] or ""), float(ends[1]) if ends and ends[1] else None, (ends and (ends[2] or ends[3]) or "").replace("Unknown", "")))
    return [f for f in found if f[0]]

def add_described(row, body, holes):
    """Links the holes that Renovate names in a pull request to it, and adds any that only Renovate knows."""
    versions = [m.groups() for c in row["changes"] if (m := re.fullmatch(r"(\S+) [^\d\s]*(\d\S*) → [^\d\s]*(\d\S*)", c))]
    for ids, title, score, severity in in_pull_request(body):
        mine = [h for h in holes if ids & set(h["ids"])]
        if not mine:
            package, version, fixed = versions[0] if versions else ("", "", "")
            name = main_id(ids)
            mine = [{"package": package, "version": version, "fixed_in": fixed, "cve": name, "ids": sorted(ids), "score": score, "severity": words(score) or severity or "Unknown", "title": title, "link": link(name), "files": [], "way": [], "development": False}]
            holes += mine
        for h in mine:
            h["update"] = row["link"]

def malicious_or_bad(hole, limit):
    return hole["cve"].startswith("MAL-") or (hole["score"] or 0) >= limit
