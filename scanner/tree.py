"""Which package brings in which, from a lock file: why a repo has a package, and whether it is only used while developing."""
import collections, json, os, re, tomllib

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
    asked = lambda part: {find("", n) for n in keys.get("", {}).get(part, {})} - {None}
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

READERS = {"bun.lock": bun, "package-lock.json": npm, "npm-shrinkwrap.json": npm, "uv.lock": uv}

def ways_in(path):
    """{(name, version): ([names from the package the repo asks for down to this one], only for development)}, by the shortest way."""
    read = READERS.get(os.path.basename(path))
    try:
        used, dev, nodes = read(path) if read else (set(), set(), {})
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return {}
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
