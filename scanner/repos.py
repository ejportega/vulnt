"""Finds your repos on GitHub, keeps full copies of them up to date, and reads their files and history."""
import datetime, http.client, json, os, re, shutil, subprocess, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

BOTS = re.compile(r"renovate|dependabot|github-actions|semantic-release|\[bot\]", re.I)

def gh(path, *args):
    """One read from GitHub's API; None when this sign-in can't read it. Waits and tries again when GitHub is busy or limits the speed."""
    for wait in (3, 15, 45, 0):
        p = subprocess.run(["gh", "api", "-X", "GET", path, *args], capture_output=True, text=True)
        if p.returncode == 0:
            return json.loads(p.stdout)
        if not wait or (re.search(r"HTTP 4\d\d", p.stderr) and not re.search(r"HTTP 429|rate limit", p.stderr, re.I)):
            return None
        time.sleep(wait)

# Reading a copy never depends on your own Git settings, which could change what git prints.
PLAIN = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

def git(folder, *args):
    return subprocess.run(["git", "-C", folder, *args], env=PLAIN, capture_output=True, text=True, errors="replace").stdout

def blobs(folder, ids):
    """{id: bytes} for many versions of files at once."""
    ids, out = list(dict.fromkeys(ids)), {}
    data = subprocess.run(["git", "-C", folder, "cat-file", "--batch"], env=PLAIN, input="".join(f"{i}\n" for i in ids).encode(), capture_output=True).stdout
    at = 0
    for i in ids:
        head, _, _ = data[at:at + 200].partition(b"\n")
        at += len(head) + 1
        if head.endswith(b" missing") or not head:
            continue
        size = int(head.split()[2])
        out[i] = data[at:at + size]
        at += size + 1
    return out

def local(path):
    """(the folder's name, that one repo) for a repo on this computer. Its latest commit is scanned, from a copy."""
    top = git(path, "rev-parse", "--show-toplevel").strip()
    if not top:
        sys.exit(f"{path} isn't in a Git repo")
    if not git(top, "rev-parse", "--verify", "-q", "HEAD").strip():
        sys.exit(f"{top} has no commits yet")
    m = re.fullmatch(r"(?:https://(?:[^@/]*@)?github\.com/|(?:ssh://)?git@github\.com[:/])([\w.-]+/[\w.-]+?)(?:\.git)?/?", git(top, "remote", "get-url", "origin").strip())
    name = os.path.basename(top)
    return name, {name: {"repo": name, "url": f"https://github.com/{m[1]}" if m else "", "from": top, "visibility": "Local", "fork": False}}

def about(r):
    return {"repo": r["name"], "url": r["html_url"], "visibility": "Private" if r["private"] else "Public", "fork": r["fork"]}

def listed(path, skip, *args):
    """{name: {repo, url, visibility, fork}} from one of GitHub's lists of repos."""
    found = {}
    for page in range(1, 101):
        got = gh(path, *args, "-F", "per_page=100", "-F", f"page={page}")
        if got is None:
            sys.exit("GitHub didn't return the list of repos. Nothing was changed. Try again in a few minutes.")
        found |= {r["name"]: about(r) for r in got if r["name"] not in skip}
        if len(got) < 100:
            break
    return found

def discover(skip=()):
    """(your username, every repo that you own)"""
    me = gh("user")
    if not me:
        sys.exit("GitHub didn't accept the sign-in. Run: gh auth login")
    return me["login"], listed("user/repos", skip, "-f", "affiliation=owner")

def discover_org(name, skip=()):
    """(the organization's name, every repo in it that this sign-in can read)"""
    org = gh(f"orgs/{name}")
    if not org:
        sys.exit(f"GitHub didn't show an organization called {name}. Check the name and your sign-in (gh auth status). If the organization uses single sign-on, run gh auth refresh and allow it there.")
    return org["login"], listed(f"orgs/{name}/repos", skip, "-f", "type=all")

def discover_one(name):
    """(the owner's name, that one repo)"""
    r = gh(f"repos/{name}")
    if not r:
        sys.exit(f"GitHub didn't show a repo called {name}. Check the name and your sign-in (gh auth status). If it belongs to an organization with single sign-on, run gh auth refresh and allow it there.")
    return r["owner"]["login"], {r["name"]: about(r)}

# Sign in to GitHub through gh, never ask in the terminal, and never run a hook or download large files.
GIT = ["git", "-c", "credential.https://github.com.helper=", "-c", "credential.https://github.com.helper=!gh auth git-credential", "-c", "core.hooksPath=/dev/null"]
QUIET = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}

def run(*args):
    return subprocess.run([*GIT, *args], env=QUIET, capture_output=True, text=True, errors="replace")

def update(folder, url):
    """A full copy whose files match GitHub's default branch. Returns '' or the reason it failed."""
    if not os.path.isdir(f"{folder}/.git") or not run("-C", folder, "remote").stdout.strip():  # none, or the empty stand-in from a scan that couldn't download it
        shutil.rmtree(folder, ignore_errors=True)
        # links are written as plain files, so a repo can't point the scan at files outside its own folder
        p = run("clone", "-q", "-c", "core.symlinks=false", url, folder)
        if p.returncode:
            shutil.rmtree(folder, ignore_errors=True)
            return p.stderr.strip() or "clone failed"
    p = run("-C", folder, "fetch", "-q", "--prune", "--prune-tags", "--tags", "--force", "origin", "+refs/heads/*:refs/remotes/origin/*")
    if p.returncode:
        return p.stderr.strip() or "fetch failed"
    p = run("-C", folder, "ls-remote", "origin", "HEAD")
    if p.returncode:
        return p.stderr.strip() or "GitHub didn't answer"
    if not p.stdout.strip():
        return ""  # an empty repo
    p = run("-C", folder, "checkout", "-q", "-f", "--detach", p.stdout.split()[0])
    return p.stderr.strip() or "checkout failed" if p.returncode else ""

def sync(repos, home, tries=3):
    """Updates every copy. Returns {repo: why} for those that GitHub didn't give; the others go on."""
    os.makedirs(home, exist_ok=True)
    for old in set(os.listdir(home)) - set(repos):
        shutil.rmtree(f"{home}/{old}")  # no longer yours or on GitHub
    left, why = list(repos), {}
    for n in range(tries):
        time.sleep(3 * n)
        with ThreadPoolExecutor(8) as pool:
            why = {r: next((l for l in e.splitlines() if l.startswith("fatal: ")), e.splitlines()[-1]).removeprefix("fatal: ") for r, e in zip(left, pool.map(lambda r: update(f"{home}/{r}", repos[r].get("from") or repos[r]["url"]), left)) if e}
        left = list(why)
        if not left:
            break
    return why

def fetch_rules(work, warn):
    """The newest public patterns. The last good copy stays when they can't be downloaded."""
    semgrep, gitleaks, python = f"{work}/semgrep-rules", f"{work}/gitleaks", f"{work}/eyalsec-rules"
    for folder, url in ((semgrep, "https://github.com/semgrep/semgrep-rules"), (gitleaks, "https://github.com/gitleaks/gitleaks"), (python, "https://github.com/EyalSec/semgrep-rules")):
        new = f"{folder}.new"
        shutil.rmtree(new, ignore_errors=True)
        if run("clone", "-q", "--depth", "1", url, new).returncode == 0:
            shutil.rmtree(folder, ignore_errors=True)
            os.rename(new, folder)
        elif os.path.isdir(folder):
            warn(f"The newest rules from {url} could not be downloaded, so the last copy was used")
        else:
            sys.exit(f"The rules from {url} could not be downloaded")
    return semgrep, f"{gitleaks}/config/gitleaks.toml", python

KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

def fetch_exploited(work, warn):
    """The CVEs that attackers are known to use, from the list that the US cyber security agency CISA keeps on GitHub."""
    path = f"{work}/exploited.json"
    try:
        with urllib.request.urlopen(KEV, timeout=60) as r:
            ids = sorted(v["cveID"] for v in json.load(r)["vulnerabilities"])
        with open(path, "w") as f:
            json.dump(ids, f)
    except (OSError, ValueError, KeyError, http.client.HTTPException):  # the last one: the download was cut off
        if not os.path.exists(path):
            warn("CISA's list of exploited vulnerabilities could not be downloaded, so the report can't say which ones attackers use")
            return set()
        warn("CISA's newest list of exploited vulnerabilities could not be downloaded, so the last copy was used")
        ids = json.load(open(path))
    return set(ids)

def files_in(folder):
    return [f for f in git(folder, "ls-files", "-z").split("\0") if f]

def last_work(folder):
    """Date of the newest commit that a bot didn't make."""
    days = [l.split("|", 1)[0] for l in git(folder, "log", "--all", "--format=%cs|%an").splitlines() if not BOTS.search(l.split("|", 1)[1])]
    return max(days, default="")

@lru_cache(None)
def blame(folder, file):
    """{line number: (commit, date, its line number in that commit)} for the latest version of a file."""
    out, here = {}, None
    for l in git(folder, "blame", "--line-porcelain", "HEAD", "--", file).splitlines():
        m = re.match(r"([0-9a-f]{40}) (\d+) (\d+)", l)
        if m:
            here = (m[1], int(m[2]), int(m[3]))
        elif l.startswith("committer-time ") and here:
            out[here[2]] = (here[0], datetime.datetime.fromtimestamp(int(l.split()[1]), datetime.timezone.utc).date().isoformat(), here[1])
    return out
