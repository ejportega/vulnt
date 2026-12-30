"""Finds your repos on GitHub, keeps full copies of them up to date, and reads their files and history."""
import datetime, json, os, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

BOTS = re.compile(r"renovate|dependabot|github-actions|semantic-release|\[bot\]", re.I)

def gh(path, *args):
    """One read from GitHub's API; None when this sign-in can't read it."""
    p = subprocess.run(["gh", "api", "-X", "GET", path, *args], capture_output=True, text=True)
    return json.loads(p.stdout) if p.returncode == 0 else None

def git(folder, *args):
    return subprocess.run(["git", "-C", folder, *args], capture_output=True, text=True, errors="replace").stdout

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
    if not os.path.isdir(f"{folder}/.git"):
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
    os.makedirs(home, exist_ok=True)
    for old in set(os.listdir(home)) - set(repos):
        shutil.rmtree(f"{home}/{old}")  # no longer yours or on GitHub
    left, why = list(repos), {}
    for _ in range(tries):
        with ThreadPoolExecutor(8) as pool:
            why = {r: e for r, e in zip(left, pool.map(lambda r: update(f"{home}/{r}", repos[r]["url"]), left)) if e}
        left = list(why)
        if not left:
            return
    sys.exit("These repos could not be read, so the last results were kept:\n" + "\n".join(f"  {r}: {e.splitlines()[-1]}" for r, e in why.items()))

def fetch_rules(work, warn):
    """The newest public patterns. The last good copy stays when they can't be downloaded."""
    semgrep, gitleaks = f"{work}/semgrep-rules", f"{work}/gitleaks"
    for folder, url in ((semgrep, "https://github.com/semgrep/semgrep-rules"), (gitleaks, "https://github.com/gitleaks/gitleaks")):
        new = f"{folder}.new"
        shutil.rmtree(new, ignore_errors=True)
        if run("clone", "-q", "--depth", "1", url, new).returncode == 0:
            shutil.rmtree(folder, ignore_errors=True)
            os.rename(new, folder)
        elif os.path.isdir(folder):
            warn(f"The newest rules from {url} could not be downloaded, so the last copy was used")
        else:
            sys.exit(f"The rules from {url} could not be downloaded")
    return semgrep, f"{gitleaks}/config/gitleaks.toml"

def files_in(folder):
    return [f for f in git(folder, "ls-files", "-z").split("\0") if f]

def last_work(folder):
    """Date of the newest commit that a bot didn't make."""
    days = [l.split("|", 1)[0] for l in git(folder, "log", "--all", "--format=%cs|%an").splitlines() if not BOTS.search(l.split("|", 1)[1])]
    return max(days, default="")

@lru_cache(None)
def blame(folder, file):
    """{line number: (commit, date)} for the latest version of a file."""
    out, here = {}, None
    for l in git(folder, "blame", "--line-porcelain", "HEAD", "--", file).splitlines():
        m = re.match(r"([0-9a-f]{40}) \d+ (\d+)", l)
        if m:
            here = (m[1], int(m[2]))
        elif l.startswith("committer-time ") and here:
            out[here[1]] = (here[0], datetime.datetime.fromtimestamp(int(l.split()[1]), datetime.timezone.utc).date().isoformat())
    return out
