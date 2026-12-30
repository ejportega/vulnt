"""./vulnt                        scans all your GitHub repos, prints every report and saves it in reports/
./vulnt <owner>/<repo>         scans one repo only, and saves its reports in repos/<owner>/<repo>/
./vulnt --org <name>           scans an organization's repos that you can read, and saves its reports in orgs/<name>/
./vulnt report                 prints the last report again, without scanning. Add <owner>/<repo> or --org <name> for theirs"""
import argparse, fcntl, os, re, shutil, subprocess, sys, tomllib
from datetime import datetime
from . import report, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = {"git": "git", "gh": "gh", "gitleaks": "gitleaks", "osv-scanner": "osv-scanner", "semgrep": "", "zizmor": ""}

NAME = r"[A-Za-z0-9][A-Za-z0-9_-]*"  # these names become folders, so nothing else is let through

def read(args):
    """(whether to only print the last report, what to scan: '' for all your repos, 'name' for an organization or 'owner/repo')"""
    p = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    p.error = lambda _: sys.exit(__doc__)
    p.add_argument("words", nargs="*")
    p.add_argument("--org")
    a = p.parse_args(args)
    again = a.words[:1] == ["report"]
    words = a.words[again:]
    if len(words) > 1 or (words and a.org is not None):
        p.error("")
    if a.org and "/" in a.org:  # --org owner/repo means that one repo
        words, a.org = [a.org], None
    if a.org is not None:
        if not re.fullmatch(NAME, a.org):
            sys.exit(f"{a.org!r} isn't the name of a GitHub organization. Use the name from its address, github.com/<name>.")
        return again, a.org
    if words:
        repo = re.sub(r"^(https://github\.com/|git@github\.com:)|(\.git)?/?$", "", words[0])  # an address works too
        if not re.fullmatch(NAME + r"/(?!\.{1,2}$)[\w.-]+", repo, re.A):
            p.error("")
        return again, repo
    return again, ""

def main(args):
    again, target = read(args)
    base = scan.folder_for(ROOT, target)
    if again:
        data = scan.load(f"{base}/results")
        sys.exit(f"There are no results yet. Run ./vulnt{f' {target}' if '/' in target else target and f' --org {target}'} first.") if not data else print(report.render(data), end="")
        return
    missing = [t for t in TOOLS if not shutil.which(t)]
    if missing:
        sys.exit(f"Missing: {', '.join(missing)}. On a Mac: brew install {' '.join(TOOLS[t] or t for t in missing)}")
    version = subprocess.run(["gitleaks", "version"], capture_output=True, text=True).stdout
    if (m := re.search(r"(\d+)\.(\d+)", version)) and (int(m[1]), int(m[2])) < (8, 25):  # older ones ignore parts of the newest rules
        sys.exit(f"Gitleaks {version.strip()} is too old for its newest rules. On a Mac: brew upgrade gitleaks")
    os.umask(0o077)  # the copies, results and reports hold private code: only you can open them
    os.makedirs(f"{ROOT}/work", exist_ok=True)
    lock = open(f"{ROOT}/work/lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Another scan is still running")
    choices = tomllib.load(open(f"{ROOT}/vulnt.toml", "rb"))
    data = scan.scan(ROOT, choices, lambda step: print(f"{step}...", file=sys.stderr, flush=True), target)
    text = report.render(data)
    os.makedirs(f"{base}/reports", exist_ok=True)
    path = f"{base}/reports/{datetime.fromisoformat(data['summary']['date']):%Y-%m-%d_%H%M%S}.log"
    with open(path, "w") as f:
        f.write(text)
    print(text, end="", flush=True)
    print(f"\nSaved in {os.path.relpath(path, ROOT)}", file=sys.stderr)

if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit("\nStopped. The last results were kept.")
