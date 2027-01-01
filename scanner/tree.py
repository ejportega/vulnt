"""Which package brings in which, from a lock file: why a repo has a package, and whether it is only used while developing."""
import collections, glob, json, os, re, tomllib
import yaml

class LOADER(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    yaml_implicit_resolvers = {}  # keeps every value as text, because YAML 1.1 reads the package names no, on, off and yes as true or false

def bun(path):
    d = json.loads(re.sub(r",(\s*[}\]])", r"\1", open(path).read()))
    keys, spaces = d["packages"], d.get("workspaces", {}).values()
    def find(parent, name):
        parts = re.findall(r"@[^/]+/[^/]+|[^/]+", parent)
        return next((k for n in range(len(parts), -1, -1) if (k := "/".join([*parts[:n], name])) in keys), None)
    nodes = {}
    for k, p in keys.items():
        info = next((x for x in p[1:] if isinstance(x, dict)), {})
        nodes[k] = (*p[0].rpartition("@")[::2], [find(k, n) for part in ("dependencies", "optionalDependencies", "peerDependencies") for n in info.get(part, {})])
    asked = lambda *parts: {find("", n) for w in spaces for part in parts for n in w.get(part, {})} - {None}
    return asked("dependencies", "optionalDependencies"), asked("devDependencies"), nodes

def npm(path):
    keys = json.load(open(path)).get("packages") or {}
    def find(parent, name):
        while True:
            if (k := f"{parent}/node_modules/{name}".lstrip("/")) in keys:
                return k
            if not parent:
                return None
            parent = parent.rpartition("node_modules/")[0].rstrip("/")
    nodes = {k: (p.get("name") or k.split("node_modules/")[-1], p.get("version", ""), [find(k, n) for part in ("dependencies", "optionalDependencies", "peerDependencies") for n in p.get(part, {})]) for k, p in keys.items() if k}
    own = [k for k in keys if "node_modules/" not in k]  # the repo itself and its workspaces
    asked = lambda part: {find(k, n) for k in own for n in keys[k].get(part, {})} - {None}
    return asked("dependencies") | asked("optionalDependencies"), asked("devDependencies"), nodes

def uv(path):
    nodes, used, dev = {}, set(), set()
    for p in tomllib.load(open(path, "rb")).get("package", []):
        needs = [x["name"] for x in p.get("dependencies", [])] + [x["name"] for xs in p.get("optional-dependencies", {}).values() for x in xs]
        if set(p.get("source", {})) & {"editable", "virtual", "directory"}:
            used |= set(needs)
            dev |= {x["name"] for xs in p.get("dev-dependencies", {}).values() for x in xs}
        else:
            nodes[p["name"]] = (p["name"], p.get("version", ""), needs)
    return used, dev, nodes

ASIDE = re.compile(r"(^|/)(docs?|tests?|e2e|examples?)(/|$)", re.I)  # workspaces in these folders count as development. Only exact names, so that an app called docs-api still counts as shipped

def pnpm(path, folder):
    """folder: where the lock file is in the repo. Workspaces are named by their place in the repo, and that is also what tells whether they are only for development."""
    def split(k):
        name, mark, version = re.match(r"/?((?:@[^/]+/)?[^/@]*)([/@]?)([^(]*)", k).groups()
        return name, version.split("_")[0] if mark == "/" else version  # before version 6, it was /name/1.0.0, or /name/1.0.0_peer@2.0.0
    folder = re.sub(r"(^|/)common/config/(?:rush|subspaces(/[^/]+))(/variants/[^/]+)?$", r"\1common/temp\2", folder)  # Rush runs pnpm there, and then keeps the file here
    kept, homes, told = {}, {}, {}
    for d in filter(None, yaml.load_all(open(path), Loader=LOADER)):  # since version 11, a first document can hold pnpm itself and its plugins, and the second one can be empty
        if "projects" in d:
            raise ValueError("the new v13 format, which pnpm still changes often")
        kept |= d.get("snapshots") or d.get("packages") or {}
        told |= d.get("packages") or {}
        for w, h in (d.get("importers") or {".": d}).items():
            homes.setdefault(os.path.normpath(os.path.join(folder, w)), {}).update(h)
    where = {k.lstrip("/"): k for k in kept}
    def find(name, version, home=folder):
        version = str(version["version"] if isinstance(version, dict) else version)
        if version.startswith("link:"):
            return os.path.normpath(os.path.join(home, version[5:]))  # another workspace
        return where.get(f"{name}@{version}") or where.get(f"{name}/{version}") or where.get(version.lstrip("/"))  # an alias names the real package
    said = lambda k, what: (told.get(k) or told.get(k.partition("(")[0]) or {}).get(what) or split(k)[what == "version"]  # of a package from a web address, the key holds the address, and since version 9 only `packages` has the version
    nodes = {k: (said(k, "name"), said(k, "version"), [find(n, v) for part in ("dependencies", "optionalDependencies") for n, v in (p.get(part) or {}).items()]) for k, p in kept.items()}
    asked = lambda w, *parts: {find(n, v, w) for part in parts for n, v in (homes[w].get(part) or {}).items()} - {None}
    spaces = {}
    for w in homes:
        used, dev = asked(w, "dependencies", "optionalDependencies"), asked(w, "devDependencies", "configDependencies", "packageManagerDependencies")
        nodes[w] = w, "", sorted(used)  # what a workspace that links to this one gets with it
        nodes.setdefault(os.path.normpath(os.path.join(w, homes[w].get("publishDirectory") or "")), nodes[w])  # the link can go to the folder that it is published from
        spaces[w] = (set(), used | dev) if ASIDE.search(w) else (used, dev)
    used, dev = (set().union(*some) for some in zip(*spaces.values()))
    return used, dev, nodes, spaces if len(spaces) > 1 or any(map(ASIDE.search, spaces)) else {}

def yarn(path):
    """yarn.lock, old and new. Which packages the repo asks for is in the package.json beside it."""
    text, nodes, ranges = open(path).read(), {}, {}
    if "__metadata:" in text:
        entries = {k: (v.get("version"), v.get("dependencies") or {}) for k, v in yaml.load(text, Loader=LOADER).items() if k != "__metadata" and "@workspace:" not in k}
    else:
        entries = {}
        for block in re.split(r"\n(?=[^\s#])", text):
            head, _, rest = block.partition(":\n")
            if m := re.search(r'^  version "?([^"\n]+)', rest, re.M):
                needs = re.findall(r'^    "?((?:@[^/\s"]+/)?[^\s"]+)"? "?([^"\n]+)"?$', "\n".join(re.findall(r"^  (?:optionalD|d)ependencies:\n((?:    .*\n?)+)", rest, re.M)), re.M)
                entries[head.replace('"', "")] = m[1], dict(needs)
    for k, (version, _) in entries.items():
        for one in k.split(", "):
            ranges[one.replace("@npm:", "@")] = k
    find = lambda n, v: ranges.get(f"{n}@{str(v).removeprefix('npm:')}")
    for k, (version, needs) in entries.items():
        nodes[k] = re.match(r"(@?[^@]+)@", k)[1], str(version), [find(n, v) for n, v in needs.items()]
    folder = os.path.dirname(path)
    asks = [json.load(open(f"{folder}/package.json"))]
    spaces = asks[0].get("workspaces") or []
    for s in spaces.get("packages", []) if isinstance(spaces, dict) else spaces:
        asks += [json.load(open(f)) for f in glob.glob(f"{glob.escape(folder)}/{s}/package.json") if ".." not in s]
    asked = lambda *parts: {find(n, v) for a in asks for part in parts for n, v in (a.get(part) or {}).items()} - {None}
    return asked("dependencies", "optionalDependencies"), asked("devDependencies"), nodes

def cargo(path):
    packages = tomllib.load(open(path, "rb")).get("package", [])
    by_name = collections.defaultdict(list)
    for p in packages:
        by_name[p["name"]].append(f"{p['name']} {p['version']}")
    find = lambda d: d if " " in d and " (" not in d else next(iter(by_name.get(d.split(" ")[0], [])), None)
    nodes = {f"{p['name']} {p['version']}": (p["name"], p["version"], [find(d) for d in p.get("dependencies", [])]) for p in packages}
    return {n for p in packages if "source" not in p for n in nodes[f"{p['name']} {p['version']}"][2]}, set(), nodes  # without a source, it is the repo's own

READERS = {"pnpm-lock.yaml": pnpm, "yarn.lock": yarn, "Cargo.lock": cargo, "bun.lock": bun, "package-lock.json": npm, "npm-shrinkwrap.json": npm, "uv.lock": uv}

def walk(used, dev, nodes):
    """{(name, version): ([names from the package that is asked for down to this one], only for development)}, by the shortest way."""
    found, seen = {}, set()
    for first, only_dev in ((sorted(used), False), (sorted(dev - used), True)):  # what the repo ships with goes first
        queue = collections.deque((k, [k]) for k in first)
        while queue:
            k, way = queue.popleft()
            if k in seen or k not in nodes:
                continue
            seen.add(k)
            found.setdefault(nodes[k][:2], ([nodes[w][0] for w in way], only_dev))
            queue.extend((n, [*way, n]) for n in nodes[k][2])
    return found

def ways_in(path, folder=""):
    """What walk finds for the whole repo, with a third value: the workspaces that have the package. Those that ship it, or when none does, those that develop with it. For pnpm only."""
    read = READERS.get(os.path.basename(path))
    try:
        used, dev, nodes, *more = pnpm(path, folder) if read is pnpm else read(path) if read else (set(), set(), {})
        found = {k: (*v, []) for k, v in walk(used, dev, nodes).items()}
        for w, (used, dev) in (more[0] if more else {}).items():
            for k, (_, only_dev) in walk(used, dev, nodes).items():
                if only_dev == found[k][1]:
                    found[k][2].append(w)
        return found
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, yaml.YAMLError):
        return {}
