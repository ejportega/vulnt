"""What a repo has set up to stay safe, read from its own files."""
import json, os, re
import yaml

CONFIG = re.compile(r"((\.github|\.gitlab)/)?(renovate\.json[5c]?|\.renovaterc(\.json[5c]?)?)")
# {a list of packages: the files beside it, or in a folder above it, that hold the exact versions}. None: OSV-Scanner reads nothing of the kind
EXACT = {"package.json": r"bun\.lock|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml", "pyproject.toml": r"uv\.lock|poetry\.lock|pdm\.lock|pylock.*\.toml|.*requirements.*\.txt", "Pipfile": r"Pipfile\.lock",
         "composer.json": r"composer\.lock", "Gemfile": r"Gemfile\.lock", "Cargo.toml": r"Cargo\.lock", "build.gradle": r"gradle\.lockfile", "build.gradle.kts": r"gradle\.lockfile", "pubspec.yaml": r"pubspec\.lock",
         "mix.exs": r"mix\.lock", "*.csproj": r"packages\.lock\.json|packages\.config", "Package.swift": None, "Podfile": None, "bun.lockb": r"bun\.lock"}
ASKS = {"package.json": r'"(dev|optional)?[dD]ependencies"\s*:\s*\{\s*"', "pyproject.toml": r"^\s*dependencies\s*=\s*\[\s*[\"']|^\[tool\.poetry\.(group\..*)?dependencies\]\s*\n(?!python\b.*\n\s*(\[|$))", "composer.json": r'"require(-dev)?"\s*:\s*\{\s*"',
        "Cargo.toml": r"^\[.*dependencies.*\]", "*.csproj": r"<PackageReference\b", "Package.swift": r"\.package\(", "build.gradle": r"\b(implementation|api|compile|classpath)\b", "build.gradle.kts": r"\b(implementation|api|classpath)\b"}

def unlocked(folder, files):
    """The package lists without exact versions: nobody can say from the repo which versions are in use, so they can't be checked."""
    names, out = set(files), []
    for f in files:
        base = os.path.basename(f)
        kind = "*.csproj" if base.endswith(".csproj") else base
        if kind not in EXACT or re.search(r"(^|/)(node_modules|vendor|Pods|\.venv)/", f):
            continue
        if kind in ASKS and not re.search(ASKS[kind], open(f"{folder}/{f}", errors="replace").read(), re.M):
            continue
        parts, exact = f.split("/")[:-1], EXACT[kind]
        above = {"/".join([*parts[:n], ""]) for n in range(len(parts) + 1)}
        if not exact or not any(re.fullmatch(exact, os.path.basename(x)) and x[:len(x) - len(os.path.basename(x))] in above for x in names):
            out.append(f)
    return out

LOCK = re.compile(r"(^|/)(bun\.lock|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|uv\.lock|poetry\.lock|pdm\.lock|Pipfile\.lock|composer\.lock|Gemfile\.lock|go\.mod|Cargo\.lock|gradle\.lockfile|packages\.lock\.json|pubspec\.lock|mix\.lock)$")
LISTS = re.compile(r"(^|/)(pyproject\.toml|requirements[^/]*\.txt|pom\.xml|build\.gradle(\.kts)?|composer\.json|Gemfile|go\.mod|Cargo\.toml|Pipfile)$")

def loose(text):
    """JSON that may hold comments and trailing commas."""
    text = re.sub(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", text, flags=re.S)
    try:
        d = json.loads(re.sub(r",(\s*[}\]])", r"\1", text))
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}

def renovate_says(home, repo, files, setting):
    """What a repo's Renovate config says about a setting, following shared configs that are also in your repos. None when it says nothing."""
    def look(folder, file, deep=0):
        path = f"{home}/{folder}/{file}"
        if deep > 4 or ".." in path or not os.path.isfile(path):
            return None
        d = loose(open(path, errors="replace").read())
        if setting in d:
            return d[setting]
        for e in d.get("extends", []):
            m = re.match(r"(?:github|local)>[^/]+/([^:/#]+)(?:(?://|:)([^#]+))?", str(e))
            if m and (got := look(m[1], (m[2] or "default").removesuffix(".json") + ".json", deep + 1)) is not None:
                return got
    name = next((f for f in files if CONFIG.fullmatch(f)), None)
    return look(repo, name) if name else None

def shares_config(folder, files):
    """Whether a repo's Renovate config builds on one from another repo."""
    return any(re.search(r'"(github|local)>', open(f"{folder}/{f}", errors="replace").read()) for f in files if CONFIG.fullmatch(f))

def workflows(folder, files):
    """(whether a workflow runs on each change, how many outside actions are used, how many of those are pinned to a commit)"""
    on_change, uses, pinned = False, 0, 0
    for f in files:
        if not re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", f):
            continue
        text = open(f"{folder}/{f}", errors="replace").read()
        try:
            d = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        on = (d.get("on", d.get(True)) or []) if isinstance(d, dict) else []  # YAML reads a bare "on" as true
        on = on if isinstance(on, dict) else dict.fromkeys([on] if isinstance(on, str) else on)
        on_change |= bool({"pull_request", "pull_request_target"} & set(on)) or ("push" in on and not (on["push"] or {}).get("branches"))
        for ref in re.findall(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", text, re.M):
            if not ref.startswith(("./", "docker://")):
                uses += 1
                pinned += bool(re.search(r"@[0-9a-f]{40}$", ref))
    return on_change, uses, pinned

def read(home, repo, files, state, packages):
    """The set-up columns of a repo. '-' means that it doesn't need one."""
    on_change, uses, pinned = workflows(f"{home}/{repo}", files)
    asks = lambda f: re.search(r'"(dev)?[dD]ependencies"\s*:\s*\{\s*"', open(f"{home}/{repo}/{f}", errors="replace").read())
    needs = bool(packages) or any(LISTS.search(f) or (os.path.basename(f) == "package.json" and asks(f)) for f in files if "node_modules/" not in f)
    alerts = renovate_says(home, repo, files, "osvVulnerabilityAlerts") if state != "Not set up" else None
    return {"setup_alerts": "-" if not needs else "yes" if alerts else "no", "setup_lock": "-" if not needs else "yes" if any(LOCK.search(f) for f in files) else "no",
            "setup_checks": "yes" if on_change else "no" if needs or uses else "-", "actions": uses, "actions_pinned": pinned, "unlocked": unlocked(f"{home}/{repo}", files)}
