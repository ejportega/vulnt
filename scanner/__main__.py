"""./vulnt           scans all your GitHub repos, prints every report and saves it in reports/
./vulnt report    prints the last report again, without scanning"""
import fcntl, os, re, shutil, subprocess, sys, tomllib
from datetime import datetime
from . import report, scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = {"git": "git", "gh": "gh", "gitleaks": "gitleaks", "osv-scanner": "osv-scanner", "semgrep": "", "zizmor": ""}

def main(args):
    if args == ["report"]:
        data = scan.load(f"{ROOT}/results")
        sys.exit("There are no results yet. Run ./vulnt first.") if not data else print(report.render(data), end="")
        return
    if args:
        sys.exit(__doc__)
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
    data = scan.scan(ROOT, choices, lambda step: print(f"{step}...", file=sys.stderr, flush=True))
    text = report.render(data)
    os.makedirs(f"{ROOT}/reports", exist_ok=True)
    path = f"reports/{datetime.fromisoformat(data['summary']['date']):%Y-%m-%d_%H%M%S}.log"
    with open(f"{ROOT}/{path}", "w") as f:
        f.write(text)
    print(text, end="", flush=True)
    print(f"\nSaved in {path}", file=sys.stderr)

if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit("\nStopped. The last results were kept.")
