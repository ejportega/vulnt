"""Packages and their known vulnerabilities. OSV-Scanner reads the package files as they are now, as each update would leave them, and as they were before."""
import collections, datetime, hashlib, html, json, os, re, subprocess
from .repos import blobs, git
from .tree import READERS, ways_in

plain = lambda text: re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", html.unescape(text).replace("\u200b", "").replace("`", "")).strip()

def osv_scanner(work, folder, warn, lists):
    """(every package in this folder, {file: why it couldn't be read}, the kinds of package without a list). The vulnerability lists are
    downloaded and compared here, so nothing about your code is sent."""
    out, empty = f"{work}/tmp/osv.json", f"{work}/tmp/osv-scanner.toml"
    open(empty, "w").close()  # in place of a repo's own osv-scanner.toml, which could hide its vulnerabilities
    args = ["osv-scanner", "scan", "source", "--recursive", "--no-ignore", "--no-resolve", "--all-packages", "--config", empty, "--offline-vulnerabilities", "--format", "json", "--output-file", out]
    env = {**os.environ, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": lists}
    for extra in (["--download-offline-databases"], []):  # the second try uses the lists from the last run
        if os.path.exists(out):
            os.remove(out)
        try:
            p = subprocess.run([*args, *extra, folder], cwd=work, env=env, capture_output=True, text=True, timeout=1800)
        except subprocess.TimeoutExpired:
            raise SystemExit("OSV-Scanner took more than 30 minutes, so the last results were kept")
        said = p.stderr + p.stdout
        unread = {m[1]: m[2] for m in re.finditer(r"extractor: (\S.*?): could not extract: (.*)", said)}
        missing = sorted(set(re.findall(r"could not load db for (.+?) ecosystem", said)))
        if missing and extra:
            continue
        if p.returncode == 128 or (p.returncode in (0, 1) and os.path.exists(out)):
            if not extra:
                warn("The newest vulnerability lists could not be downloaded, so the last ones were used")
            return (json.load(open(out))["results"] or [] if os.path.exists(out) else []), unread, missing
    raise SystemExit("OSV-Scanner failed, so the last results were kept:\n" + p.stderr[-1500:])

BEFORE_RELEASE = re.compile(r"[-_.]?(alpha|beta|canary|next|snapshot|preview|pre|dev|rc|cr|a|b|m)[-_.]?(\d*)", re.I)

def number(version):
    """A version as something to sort by: 2.0.0-rc.1 comes before 2.0, which is the same as 2.0.0."""
    version = version.split("+")[0].strip().lstrip("vV=")
    main = re.match(r"\d+(?:\.\d+)*", version)
    if not main:
        return (), 1, 0, 0
    parts = [int(n) for n in main[0].split(".")]
    while parts and not parts[-1]:
        parts.pop()
    early = BEFORE_RELEASE.match(version, main.end())
    return (tuple(parts), 0, "dcabmpr".find(early[1][0].lower()), int(early[2] or 0)) if early else (tuple(parts), 1, 0, 0)  # dev, canary, alpha, beta, milestone, preview, rc

same_name = lambda name: re.sub(r"[-_.]+", "-", name).lower()

def fixed_in(records, package):
    """(the first version without the hole, the advisory that says so), from the range that the version in use falls in; '' and '' when there is none yet."""
    fixes = []
    for i, a in ((r["id"], a) for r in records for a in r.get("affected", []) if same_name(a.get("package", {}).get("name", "")) == same_name(package["name"])):
        for events in (r["events"] for r in a.get("ranges", []) if r["type"] != "GIT"):
            start = "0"
            for e in events:
                start = e.get("introduced", start)
                if "fixed" in e and number(start) <= number(package["version"]) < number(e["fixed"]):
                    fixes.append((e["fixed"], i))
    return max(fixes, key=lambda f: number(f[0]), default=("", ""))

LEVELS = ("Critical", "High", "Medium", "Low", "Unknown")

def words(score):
    return "" if score is None else "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"

def weight(hole):
    """A score to sort and choose by. An advisory can give a level without a score, and then the lowest score of that level counts."""
    return hole["score"] if hole["score"] is not None else {"Critical": 9.0, "High": 7.0, "Medium": 4.0, "Low": 0.1}.get(hole["severity"], 0)

def link(i):
    return f"https://nvd.nist.gov/vuln/detail/{i}" if i.startswith("CVE-") else f"https://github.com/advisories/{i}" if i.startswith("GHSA-") else f"https://osv.dev/vulnerability/{i}"

def main_id(ids):
    """The id people know best. MAL marks a package that is itself malicious, so it goes first."""
    return min(ids, key=lambda i: ({"MAL": 0, "CVE": 1, "GHSA": 2}.get(i.split("-")[0], 3), i))

# Every kind of file that OSV-Scanner reads
READ = re.compile(r"""(^|/)(bun\.lock|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|uv\.lock|poetry\.lock|pdm\.lock|pylock[^/]*\.toml|Pipfile\.lock|composer\.lock
    |Gemfile\.lock|gems\.locked|go\.mod|Cargo\.lock|pom\.xml|(buildscript-)?gradle\.lockfile|gradle/verification-metadata\.xml|packages\.lock\.json|packages\.config|([^/]+\.)?deps\.json|pubspec\.lock
    |mix\.lock|conan\.lock|renv\.lock|stack\.yaml\.lock|cabal\.project\.freeze|[^/]*requirements[^/]*\.txt|requirements/[^/]+\.txt)$""", re.X)
PIP = re.compile(r"(^|/)([^/]*requirements[^/]*|requirements/[^/]+)\.txt$")
COPIED_IN = re.compile(r"(^|/)(node_modules|\.venv|site-packages)/")

def requirements(text):
    """(the lines of a requirements file with an exact version, [names without one], [other files it takes in])"""
    exact, loose, more = [], [], []
    for l in re.sub(r"\\\r?\n", " ", text).splitlines():
        l = re.sub(r"(^|\s)#.*", "", l).strip()
        if m := re.match(r"(?:-r|--requirement)[\s=]+(\S+)", l):
            more.append(m[1])
        elif re.match(r"[A-Za-z0-9][\w.-]*\s*(\[[^\]]*\])?\s*===?\s*[^\s*,;]+\s*(;|--|$)", l):
            exact.append(l)
        elif m := re.match(r"([A-Za-z0-9][\w.-]*)\s*(\[[^\]]*\])?\s*([<>=!~;]|$)", l):
            loose.append(m[1])
    return exact, loose, more

def tidy(name, data):
    """A package file as OSV-Scanner can read it. Old npm versions wrote '"resolved": false', and one such line makes it skip the whole file."""
    return re.sub(rb'("resolved":\s*)false', rb'\1""', data) if name in ("package-lock.json", "npm-shrinkwrap.json") else data

class Shelf:
    """The package files of many versions of many repos, each different one kept and scanned only once."""

    def __init__(self, folder):
        self.folder, self.kept, self.loose = folder, set(), {}

    def add(self, repo, tree):
        """{path in the repo: where it is on the shelf}, for the package files of a commit or a trial merge."""
        ids = {}
        for l in git(repo, "ls-tree", "-r", "-z", tree).split("\0"):
            about, _, path = l.partition("\t")
            if path and about.split()[1] == "blob" and not COPIED_IN.search(path):
                ids[path] = about.split()[2]
        wanted = [f for f in ids if READ.search(f)]
        if not wanted:
            return {}
        poms = {f: ids[f] for f in wanted if f.endswith("pom.xml")}  # these take versions from each other, so they stay together
        together = "pom-" + hashlib.sha1(json.dumps(sorted(poms.items())).encode()).hexdigest()
        place, write, todo = {}, {}, [f for f in wanted if f not in poms]
        for f in poms:
            place[f] = f"{together}/{f}"
            write[place[f]] = poms[f]
        pip = blobs(repo, [ids[f] for f in todo if PIP.search(f)])
        while todo:
            f = todo.pop()
            if f in place:
                continue
            name, key = os.path.basename(f), ids[f]
            if PIP.search(f) or key in pip:
                name = "requirements.txt"
                pip |= {} if key in pip else blobs(repo, [key])
                for other in requirements(pip.get(key, b"").decode(errors="replace"))[2]:  # -r other.txt
                    other = os.path.normpath(os.path.join(os.path.dirname(f), other))
                    if other in ids and other not in place:
                        pip |= blobs(repo, [ids[other]])
                        todo.append(other)
            elif name == "go.mod" and (sums := ids.get(f[:-3] + "sum")):  # older ones list indirect packages only there
                key = hashlib.sha1((key + sums).encode()).hexdigest()
                write[f"{key}/go.sum"] = sums
            elif name == "verification-metadata.xml":
                name = f"gradle/{name}"
            place[f] = f"{key}/{name}"
            write[place[f]] = ids[f]
        write = {to: i for to, i in write.items() if to not in self.kept}
        for to, i in write.items():
            self.kept.add(to)
        data = blobs(repo, write.values())
        for to, i in write.items():
            text = tidy(os.path.basename(to), data.get(i, b""))
            if to.endswith("/requirements.txt"):
                exact, loose, _ = requirements(text.decode(errors="replace"))
                self.loose[to] = loose
                text = "\n".join(exact).encode()
            os.makedirs(os.path.dirname(f"{self.folder}/{to}"), exist_ok=True)
            with open(f"{self.folder}/{to}", "wb") as f:
                f.write(text)
        return place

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
        elif READ.search(l) and not COPIED_IN.search(l):
            days[day] = commit
    return thin_out(days, today)

DEVELOPMENT = {"dev", "development", "develop", "test", "tests", "lint", "docs", "typing"}

def by_file(results, folder, exploited=()):
    """{place on the shelf: ({(name, version)}, [hole])}"""
    found, folder = {}, os.path.realpath(folder)
    for source in results:
        packages, holes = set(), []
        for x in source["packages"]:
            p = {"version": "", **x["package"]}
            packages.add((p["name"], p["version"]))
            records = {v["id"]: v for v in x.get("vulnerabilities", []) if not v.get("withdrawn")}
            for g in x.get("groups", []):
                mine = [records[i] for i in g["ids"] if i in records]
                if not mine and any(v["id"] in g["ids"] for v in x.get("vulnerabilities", [])):
                    continue  # its makers have withdrawn it
                ids = sorted({*g["ids"], *g.get("aliases", [])})
                name, score = main_id(ids), float(g["max_severity"]) if g.get("max_severity") else None
                said = next((s.capitalize().replace("Moderate", "Medium") for v in mine if isinstance(s := (v.get("database_specific") or {}).get("severity"), str)), "")
                fixed, says_so = fixed_in(mine, p)
                holes.append({"package": p["name"], "version": p["version"], "fixed_in": fixed, "fix_from": says_so, "cve": name, "ids": ids, "score": score,
                    "severity": "Critical" if name.startswith("MAL-") else words(score) or (said if said in LEVELS else "Unknown"), "exploited": not exploited.isdisjoint(ids) if exploited else False,
                    "title": plain(next((v["summary"] for v in sorted(mine, key=lambda v: not v["id"].startswith("GHSA-")) if v.get("summary")), "")), "link": link(name),
                    "development": bool(x.get("dependency_groups")) and set(x["dependency_groups"]) <= DEVELOPMENT})
        found[os.path.relpath(source["source"]["path"], folder)] = packages, holes
    return found

def kinds(results, folder):
    """{place on the shelf: the kinds of package in it, such as npm}"""
    folder = os.path.realpath(folder)
    return {os.path.relpath(s["source"]["path"], folder): {x["package"].get("ecosystem", "").split(":")[0] for x in s["packages"]} for s in results}

def inherited(places, read):
    """The packages in these pom.xml files without a version of their own. It comes from a parent or a list of versions that isn't in the repo."""
    return sorted({name for f, place in places.items() if f.endswith("pom.xml") for name, version in read.get(place, ((), ()))[0] if not version or "${" in version})

def gather(places, read):
    """({(name, version)}, {(package, version, id): hole}) for one version of a repo. places: {path: place on the shelf}"""
    packages, found = set(), {}
    for f, place in sorted(places.items()):
        some, holes = read.get(place, ((), ()))
        packages |= set(some)
        for h in holes:
            row = found.setdefault((h["package"], h["version"], h["cve"]), {**h, "files": [], "way": [], "workspaces": [], "update": ""})
            row["files"].append(f)
            row["development"] = row["development"] and h["development"]
    return packages, found

def explain(holes, folder):
    """Adds how each vulnerable package got into the repo, and which workspaces have it. Returns the lock files that should tell but couldn't be read."""
    ways = {}
    for h in holes:
        for f in h["files"]:
            if f not in ways:
                ways[f] = ways_in(f"{folder}/{f}", os.path.dirname(f))
        known = {f: ways[f][(h["package"], h["version"])] for f in h["files"] if (h["package"], h["version"]) in ways[f]}
        if known:
            h["way"], only_dev, _ = min(known.values(), key=lambda k: (k[1], len(k[0])))
            named = {f: known[f][2] if f in known else [] for f in h["files"] if f not in known or known[f][1] == only_dev}
            if any(named.values()):  # next to these, a file that names no workspaces is listed itself, or the list would look complete without it
                h["workspaces"] = sorted({w for f, some in named.items() for w in some or [f]})
            h["development"] = h["development"] or len(known) == len(h["files"]) and only_dev
    return [f for f in ways if not ways[f] and os.path.basename(f) in READERS]

def history(days, found, now, today):
    """One row per day: how many known holes the active repos had, judged by what is known today."""
    rows, state = [], {}
    count = lambda holes: collections.Counter(h["severity"] for h in (holes.values() if isinstance(holes, dict) else holes))
    for day in sorted({d for r in days for d in days[r]} | {today}):
        for r in days:
            if day in days[r]:
                state[r] = count(found.get((r, day), {}))
        if day == today:
            state = {r: count(now.get(r, [])) for r in days}
        n = sum(state.values(), collections.Counter())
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
            mine = [{"package": package, "version": version, "fixed_in": fixed, "fix_from": "", "cve": name, "ids": sorted(ids), "score": score, "severity": words(score) or severity or "Unknown", "title": title, "link": link(name), "files": [], "way": [], "workspaces": [], "development": False, "exploited": False}]
            holes += mine
        for h in mine:
            h["update"] = row["link"]

def malicious_or_bad(hole, limit):
    return hole.get("exploited", False) or hole["cve"].startswith("MAL-") or weight(hole) >= limit
