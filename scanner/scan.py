"""One scan: update the copies, run every tool, and save the results only when all of it worked."""
import datetime, hashlib, json, os, shutil, sys, tempfile, time, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from . import code, compare, cves, keys, repos as github, setup, updates

NAMES = ("summary", "repos", "matches", "places", "cves", "pulls", "history", "types", "changes")

def hide(value, secrets):
    """The same data with every known key taken out, wherever it appears."""
    if isinstance(value, str):
        for s in secrets:
            value = value.replace(s, "••••••••")
        return value
    if isinstance(value, dict):
        return {k: hide(v, secrets) for k, v in value.items()}
    return [hide(v, secrets) for v in value] if isinstance(value, list) else value

def load(folder):
    try:
        return {n: json.load(open(f"{folder}/{n}.json")) for n in NAMES}
    except FileNotFoundError:
        return None

def save(data, secrets, folder):
    """Swaps in the new results in one step. Stops if a key is still in them."""
    text = {n: json.dumps(data[n], ensure_ascii=False, indent=1) for n in NAMES}
    if any(s in t or json.dumps(s, ensure_ascii=False)[1:-1] in t for s in secrets for t in text.values()):
        sys.exit("A key was still in the results, so they were not saved")
    new = tempfile.mkdtemp(prefix=".results-", dir=os.path.dirname(folder))
    for n in NAMES:
        with open(f"{new}/{n}.json", "w") as f:
            f.write(text[n] + "\n")
    shutil.rmtree(folder, ignore_errors=True)
    os.rename(new, folder)

def scan(root, choices, say):
    began, warnings = time.time(), []
    work, home, tmp, results = f"{root}/work", f"{root}/work/repos", f"{root}/work/tmp", f"{root}/results"
    os.makedirs(tmp, exist_ok=True)
    before, today = load(results), datetime.date.today()

    say("Listing your repos on GitHub")
    owner, repos = github.discover(choices["repos"]["skip"])
    if not repos:
        sys.exit("GitHub shows no repos for this sign-in")
    if before and before["summary"].get("owner", owner) != owner:
        before = None  # another account's results are no use to compare with
    say(f"Updating copies of {len(repos)} repos")
    github.sync(repos, home)
    say("Downloading the newest rules")
    semgrep_rules, gitleaks_rules = github.fetch_rules(work, warnings.append)
    folder = lambda r: f"{home}/{r}"
    files = {r: github.files_in(folder(r)) for r in repos}
    ready = [r for r in repos if files[r]]
    last = {r: github.last_work(folder(r)) for r in repos}
    active = {r: bool(last[r]) and (today - datetime.date.fromisoformat(last[r])).days <= choices["repos"]["active_days"] for r in repos}
    matches, places, secrets, says = [], [], set(), keys.rule_texts(gitleaks_rules)

    def add(r, kind, tool, rule, found, **more):
        for p in found:
            p["link"] = f"{repos[r]['url']}/blob/{'HEAD' if p['latest'] else p['commit']}/{urllib.parse.quote(p['file'])}#L{p['line']}"
        first = found[0]
        # a key's id also depends on its commit and line, because one file can hold several keys
        id_ = hashlib.sha1("|".join((r, kind, rule, first["file"], *([first["commit"], str(first["line"])] if kind == "Key" else []))).encode()).hexdigest()[:10]
        matches.append({"id": id_, "repo": r, "visibility": repos[r]["visibility"], "active": active[r], "kind": kind, "tool": tool, "rule": rule, **says.get(rule.split(" / ")[0], {"says": "", "more": ""}), **first, "commit": first["commit"][:7],
                        "latest": any(p["latest"] for p in found), "places": len(found), "files": len({p["file"] for p in found}), **more})
        places.extend({"match_id": id_, **{k: p[k] for k in ("file", "line", "latest", "code", "date", "link")}} for p in found)

    say("Trying out Renovate's pull requests")
    trial = f"{work}/trial"  # package files only: after each update, and on each day they changed
    shutil.rmtree(trial, ignore_errors=True)
    os.makedirs(trial)
    pulls, texts, state = updates.renovate(owner, repos, files, home, trial, warnings.append)
    days = {r: cves.days_changed(folder(r), today) for r in ready if active[r]}
    for r in days:
        for day, commit in days[r].items():
            cves.copy_package_files(folder(r), commit, f"{trial}/day~{r}~{day}")

    say("Running Gitleaks, Semgrep, zizmor and OSV-Scanner")
    with ThreadPoolExecutor(4) as pool:
        rules = code.choose_rules(semgrep_rules, f"{tmp}/rules.yml", choices["code"])
        semgrep = pool.submit(code.semgrep_matches, home, ready, f"{tmp}/rules.yml", tmp, choices["code"], warnings.append)
        zizmor = pool.submit(code.workflow_matches, home, choices["code"])
        osv = pool.submit(cves.osv_scanner, work, ["repos", "trial"], warnings.append)
        for r, (rows, found) in zip(ready, pool.map(lambda r: keys.key_matches(folder(r), gitleaks_rules, choices["keys"]), ready)):
            secrets |= found
            for t in rows:
                add(r, t["kind"], "Gitleaks", t["rule"], t["places"], random=t["random"], expires=t["expires"])
        flagged, zizmor_says = zizmor.result()
        says |= zizmor_says | code.rule_texts(rules)
        for (r, rule), (tool, at) in code.merge(semgrep.result(), flagged).items():
            add(r, "Code", tool, rule, code.places(home, r, at), random=None, expires="")
        packages, found = cves.by_place(osv.result(), work)
    shutil.rmtree(trial)

    now = {r: list(found.get(f"repos/{r}", {}).values()) for r in repos}
    for r in repos:
        cves.explain(now[r], folder(r))
    updates.compare(pulls, texts, found, now)
    holes = [{"repo": r, "visibility": repos[r]["visibility"], "active": active[r], **h} for r in repos for h in now[r]]
    holes.sort(key=lambda h: (not h["active"], not h["cve"].startswith("MAL-"), -(h["score"] or 0), h["repo"].lower(), h["package"], h["cve"]))
    matches.sort(key=lambda m: (["Key", "Code", "Unlikely key"].index(m["kind"]), m["visibility"] != "Public", -m["places"], m["repo"], m["rule"], m["file"]))

    rows = []
    for r, m in repos.items():
        count = lambda kind: sum(x["places"] for x in matches if x["repo"] == r and x["kind"] == kind)
        rows.append({**m, "active": active[r], "last": last[r], "commits": int(github.git(folder(r), "rev-list", "--all", "--count") or 0), "files": len(files[r]), "packages": len(packages.get(f"repos/{r}", ())),
                     "keys": count("Key"), "code": count("Code"), "unlikely": count("Unlikely key"), "cves": sum(h["repo"] == r for h in holes),
                     **{f"cves_{l.lower()}": sum(h["severity"] == l for h in now[r]) for l in cves.LEVELS},
                     "renovate": state[r][0], "renovate_link": state[r][1], **setup.read(home, r, files[r], state[r][0], packages.get(f"repos/{r}")), "pulls": sum(p["repo"] == r and p["status"] in ("Open", "Setup") for p in pulls)})
    rows.sort(key=lambda r: (-r["keys"], not r["active"], -r["code"], r["repo"].lower()))
    total = lambda k: sum(r[k] for r in rows)
    summary = {"owner": owner, "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "seconds": 0, "repos": len(rows), "active": total("active"), "files": total("files"), "commits": total("commits"), "packages": total("packages"),
               "keys": total("keys"), "code": total("code"), "unlikely": total("unlikely"), "cves": len(holes), "cves_active": sum(h["active"] for h in holes), **{f"active_{l.lower()}": sum(h["active"] and h["severity"] == l for h in holes) for l in cves.LEVELS}, "ready": sum(p["state"] == "Ready to merge" for p in pulls), "pulls": sum(p["status"] == "Open" for p in pulls), "setups": sum(p["status"] == "Setup" for p in pulls),
               "renovate_on": sum(r["renovate"] == "On" for r in rows), "semgrep_rules": len(rules), "cve_score": choices["summary"]["cve_score"], "active_days": choices["repos"]["active_days"], "warnings": warnings}
    data = {"summary": summary, "repos": rows, "matches": matches, "places": places, "cves": holes, "pulls": pulls, "history": cves.history(days, found, now, today.isoformat()), "types": code.languages({r: files[r] for r in ready}, rules)}
    data["changes"] = compare.changes(before, data)
    summary["compared_with"] = before["summary"]["date"] if before else ""
    summary["seconds"] = round(time.time() - began)
    data = hide(data, sorted(secrets, key=len, reverse=True))
    save(data, secrets, results)
    return data
