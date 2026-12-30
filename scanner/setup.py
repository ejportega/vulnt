"""What a repo has set up to stay safe, read from its own files."""
import json, os, re
import yaml

CONFIG = re.compile(r"((\.github|\.gitlab)/)?(renovate\.json[5c]?|\.renovaterc(\.json[5c]?)?)")
LOCK = re.compile(r"(^|/)(bun\.lock|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|uv\.lock|poetry\.lock|pdm\.lock|Pipfile\.lock|composer\.lock|Gemfile\.lock|go\.mod|Cargo\.lock)$")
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
            "setup_checks": "yes" if on_change else "no" if needs or uses else "-", "actions": uses, "actions_pinned": pinned}
