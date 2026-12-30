"""Package updates: reads the pull requests of Renovate and Dependabot, and the dashboard issue that Renovate keeps in each repo."""
import collections, hashlib, re, subprocess
from concurrent.futures import ThreadPoolExecutor
from . import cves
from .cves import plain
from .repos import PLAIN, gh, git, run
from .setup import CONFIG

SECURITY = re.compile(r"\s*\[security\]", re.I)  # lower case where commits follow Conventional Commits
MAJOR = re.compile(r" to v\d+(?: \[SECURITY\])?$|\(major\)$", re.I)  # how Renovate words the title of a major update

def by_bot(bot, where, kind, warn):
    """[pull requests or issues that are open], and whether GitHub gave them all"""
    items, name = [], bot.capitalize()
    for page in range(1, 11):
        got = gh("search/issues", "-f", f"q={where} author:app/{bot} is:open is:{kind}", "-F", "per_page=100", "-F", f"page={page}")
        if got is None or got["incomplete_results"]:
            break
        items += got["items"]
        if len(items) >= got["total_count"]:
            return items, True
    warn(f"GitHub's search stops at 1,000 results, so some of {name}'s {kind} list is missing" if len(items) >= 1000 else f"GitHub didn't return all of {name}'s {kind} list, so some updates may be missing")
    return items, False

def checks(slug, sha):
    """How the checks on a commit ended; None when GitHub doesn't say."""
    runs, status = gh(f"repos/{slug}/commits/{sha}/check-runs", "-F", "per_page=100"), gh(f"repos/{slug}/commits/{sha}/status", "-F", "per_page=100")
    if runs is None or status is None or runs.get("total_count", 0) > 100 or status.get("total_count", 0) > 100:
        return None
    words = {"success": "passed", "pending": "pending", "failure": "failed", "error": "failed", "timed_out": "failed", "action_required": "failed", "cancelled": "failed", "startup_failure": "failed", "stale": "pending"}
    ends = [(words.get(r["conclusion"] or "pending"), r["name"], r["name"]) for r in runs["check_runs"]] + [(words.get(s["state"]), s["context"], s["description"] or s["context"]) for s in status["statuses"]]
    n = collections.Counter(e[0] for e in ends)
    return {"failed": n["failed"], "pending": n["pending"], "passed": n["passed"], "failing": [e[1] for e in ends if e[0] == "failed"], "waits_for": next((e[2] for e in ends if e[0] == "pending"), "")}

def state_of(row):
    """Where an open update stands, from its checks, its conflicts and its size."""
    c = row["checks"]
    return ("Blocked" if row["conflicts"] or (c and c["failed"]) else "Checks unknown" if c is None else "Waiting" if c["pending"] or row["draft"] else "Major" if row["size"] == "Major" else "Ready to merge")

def size_of(row):
    """Major, Minor or Patch: the biggest version change in an update. Without the version in use, only a major one can be told apart."""
    if row["status"] == "Setup":
        return ""
    if re.search(r"lock file maintenance", row["title"], re.I):
        return "Lock file"
    if row["major"]:
        return "Major"
    sizes = set()
    for change in row["changes"]:
        m = re.search(r" [^\d\s]*(\d[\w.]*) → [^\d\s]*(\d[\w.]*)$", change)
        if not m:
            return "Minor or patch"
        old, new = ([int(n) for n in re.findall(r"\d+", v)] + [0, 0] for v in m.groups())
        sizes.add("Major" if old[0] != new[0] else "Minor" if old[1] != new[1] else "Patch")
    return min(sizes, key=["Major", "Minor", "Patch"].index) if sizes else "Minor or patch"

def table_changes(body):
    """'name old → new' for each row of the table in a Renovate pull request."""
    out, head = [], None
    for l in body.split("\n---\n")[0].splitlines():
        cells = [c.strip() for c in l.strip().strip("|").split(" | ")] if l.startswith("|") else None
        if not cells:
            head = None
        elif head is None:
            head = [plain(c) for c in cells]
        elif "Package" in head and "Change" in head and not l.startswith("|-") and len(cells) == len(head):
            out.append(f"{plain(cells[head.index('Package')]).split(' (')[0]} {plain(cells[head.index('Change')])}")
    return list(dict.fromkeys(out))

def dependabot_changes(title, body):
    """The same for Dependabot, which writes it in the title, or for a group of packages in a line for each."""
    found = re.findall(r"^Updates `([^`]+)` from (\S+) to (\S+)", body, re.M) or re.findall(r"\b[Bb]ump (\S+) from (\S+) to (\S+)", title)
    return list(dict.fromkeys(f"{name} {old} → {new}" for name, old, new in found))

def planned(body):
    """(title, packages) for each update that a setup pull request says Renovate will open."""
    for title, text in re.findall(r"<details>\s*<summary>(.*?)</summary>(.*?)</details>", body.partition("### What to Expect")[2], re.S):
        yield plain(title), [plain(n) + ("" if v.startswith("sha") else f" → {v}") for n, v in re.findall(r"- Upgrade (\[[^\]]*\]\([^)]*\)|\S+) to `([^`]+)`", text)]

def waiting(body):
    """(section, title, packages) for each update on the dashboard issue that has no pull request yet."""
    for part in re.split(r"^## ", body.partition("## Detected Dependencies")[0], flags=re.M)[1:]:
        for text in re.findall(r"^ - \[[ x]\] <!-- [a-zA-Z]+-branch=\S+ -->(.*)$", part, re.M):
            if "](../pull/" not in text:
                title, _, names = text.partition(" (`")
                yield part.splitlines()[0].strip(), plain(title), [plain(n) for n in names.rstrip(")").split(", ") if n]

def trial_merge(folder, row, keep, warn):
    """Merges a pull request in the local copy only, and gives keep() the files that it would leave. Sets whether it conflicts, and returns its commit."""
    ref = f"refs/vulnt/{row['number']}"
    if run("-C", folder, "fetch", "-q", "--force", "origin", f"refs/pull/{row['number']}/head:{ref}").returncode:
        warn(f"{row['repo']} #{row['number']} could not be downloaded, so what it fixes is unknown")
        return ""
    commit = git(folder, "rev-parse", ref).strip()
    merge = subprocess.run(["git", "-C", folder, "merge-tree", "--write-tree", "HEAD", ref], env=PLAIN, capture_output=True, text=True)
    git(folder, "update-ref", "-d", ref)  # the search for keys reads every ref, so this one can't stay
    if merge.returncode == 0:
        keep(row, merge.stdout.split("\n")[0])
        row["tried"] = True
    elif merge.returncode == 1:
        row["conflicts"] = True
    else:
        warn(f"{row['repo']} #{row['number']} could not be tried out, so what it fixes is unknown. This needs Git 2.38 or newer")
    return commit

def read(owner, repos, files, home, keep, warn, where):
    """(one row per update, {row id: text}, {repo: (state, link)})"""
    rows, texts = [], {}
    state = {r: ("Set up, no report yet", "") if any(CONFIG.fullmatch(f) for f in files[r]) else ("Not set up", "") for r in repos}

    def add(r, status, title, changes, link, **more):
        rows.append({"id": hashlib.sha1("|".join((r, status, title, link)).encode()).hexdigest()[:10], "repo": r, "visibility": repos[r]["visibility"], "status": status, "state": "", "title": SECURITY.sub("", title),
                     "security": bool(SECURITY.search(title)), "major": bool(MAJOR.search(title)), "changes": changes, "link": link, "number": None, "opened": "", "checks": None, "draft": False, "conflicts": False, "tried": False,
                     "fixes": 0, "adds": 0, "plans": 0, "plans_security": 0, **more})
        rows[-1]["size"] = size_of(rows[-1])
        return rows[-1]

    found, whole = by_bot("renovate", where, "pull-request", warn)
    more_found, more_whole = by_bot("dependabot", where, "pull-request", warn)
    tried = collections.defaultdict(list)
    for x in found + more_found:
        r, body, link = x["repository_url"].rsplit("/", 1)[1], (x["body"] or "").replace("\r\n", "\n"), x["html_url"]
        if r not in repos:
            continue
        more = {"number": x["number"], "opened": x["created_at"][:10], "draft": bool(x.get("draft"))}
        dependabot = x["user"]["login"].startswith("dependabot")
        if "### What to Expect" in body and not dependabot:
            plans = list(planned(body))
            state[r] = ("Setup not merged", link)
            add(r, "Setup", x["title"], [], link, plans=len(plans), plans_security=sum(bool(SECURITY.search(p[0])) for p in plans), **more)
            for title, packages in plans:
                add(r, "After setup", title, packages, link)
            continue
        row = add(r, "Open", x["title"], dependabot_changes(x["title"], body) if dependabot else table_changes(body), link, bot="Dependabot" if dependabot else "Renovate", **more)
        row["security"] = row["security"] or bool(cves.in_pull_request(body))
        texts[row["id"]] = body
        tried[r].append(row)

    def try_out(rows):  # one repo's updates, one after another, because Git locks a repo while it downloads
        for row in rows:
            commit = trial_merge(f"{home}/{row['repo']}", row, keep, warn)
            row["checks"] = checks(f"{owner}/{row['repo']}", commit) if commit else None
            if row["checks"] is None:
                warn(f"{row['repo']} #{row['number']}: its checks could not be read")
            row["state"] = state_of(row)
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(try_out, tried.values()))
    dashboards, all_dashboards = by_bot("renovate", where, "issue", warn)
    for x in dashboards:
        r, body = x["repository_url"].rsplit("/", 1)[1], (x["body"] or "").replace("\r\n", "\n")
        if r in repos and "## Detected Dependencies" in body:
            state[r] = ("On", x["html_url"])
            for section, title, packages in waiting(body):
                add(r, section, title, packages, x["html_url"])
    return rows, texts, state, whole and more_whole and all_dashboards

STATES = ("Ready to merge", "Major", "Blocked", "Checks unknown", "Waiting")

def compare(rows, texts, found, holes):
    """Counts the known holes that each update closes, by comparing its trial merge with the repo as it is now, and links them to it."""
    for p in rows:
        if p["status"] != "Open":
            continue
        mine = holes.setdefault(p["repo"], [])
        if p["tried"]:
            after = {(h["package"], h["cve"]) for h in found.get((p["repo"], p["number"]), {}).values()}
            p["fixes"], p["adds"] = len({(h["package"], h["cve"]) for h in mine} - after), len(after - {(h["package"], h["cve"]) for h in mine})
            for h in mine:
                if (h["package"], h["cve"]) not in after and not h["update"]:
                    h["update"] = p["link"]
        cves.add_described(p, texts[p["id"]], mine)
        p["fixes"] = max(p["fixes"], sum(h["update"] == p["link"] for h in mine))
    order = ["Open", "Setup"]
    rows.sort(key=lambda p: (order.index(p["status"]) if p["status"] in order else 2, STATES.index(p["state"]) if p["state"] else 0, not p["security"], -p["fixes"], -p["plans_security"], -p["plans"], p["repo"].lower(), p["number"] or 0, p["title"]))
