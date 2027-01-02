"""What is new or gone since the last good scan."""
import collections

def things(data):
    """{(what, repo, identity): how to show it}"""
    found = {("repo", r["repo"], ""): r["repo"] for r in data["repos"]}
    for h in data["cves"]:
        found[("vulnerability", h["repo"], f"{h['package']} {h['cve']}")] = f"{h['cve']} in {h['package']} {h['version']}" + (f", score {h['score']}" if h["score"] is not None else "")
    for p in data["pulls"]:
        if p["status"] == "Open":
            found[("update", p["repo"], str(p["number"]))] = f"#{p['number']} {p['title']}"
    return found

def places_in(data):
    """Every place of a key or of risky code: (what, repo, file, rule's name, what tells it from others there, line). Lines move when something is added
    above them, so a line number doesn't count. A key is known by the commit that brought it in and its line then, and risky code by its text."""
    found, matches = [], {m["id"]: m for m in data["matches"]}
    for p in data["places"]:
        if m := matches.get(p["match_id"]):
            what = m["kind"].lower()
            itself = p.get("code", "") if what == "code" else (p.get("commit", ""), p.get("born"))
            found += [(what, m["repo"], p["file"], name, itself, p.get("line", 0)) for name in m["rule"].split(" / ")]
    return sorted(found, key=lambda x: (*x[:4], x[5]))

def only_in(some, others):
    """{(what, repo, file, rule's name): [the lines of places that only the first of two scans lists]}"""
    known, found = collections.Counter(x[:5] for x in others), collections.defaultdict(list)
    for x in some:
        if known[x[:5]]:
            known[x[:5]] -= 1
        else:
            found[x[:4]].append(x[5])
    return found

def place_changes(before, now):
    """(gone, new), each as in things()"""
    was, now = places_in(before), places_in(now)
    if any(x[4][1] is None for x in was if x[0] != "code"):  # the last results can be from before the line was kept
        was, now = ([(*x[:4], x[4][0] if x[0] != "code" else x[4], x[5]) for x in some] for some in (was, now))
    gone, new = only_in(was, now), only_in(now, was)
    for k in gone.keys() & new.keys():
        if k[0] == "code":  # a changed line looks gone and new, so only what remains after that is gone
            gone[k] = gone[k][len(new[k]):]
    had, left = (collections.Counter(x[:4] for x in some) for some in (was, now))
    def rows(found, tell):
        together = collections.defaultdict(list)  # a finding of two tools has two names
        for (what, repo, file, name), lines in found.items():
            if lines:
                together[what, repo, file, tell((what, repo, file, name), lines)].append(name)
        return {(what, repo, text): text for (what, repo, file, more), names in together.items() for text in [f"{' / '.join(names)} in {file}{more}"]}
    def where(_, lines):
        some = sorted({l for l in lines if l})
        return f", line{'s' * (len(some) > 1)} {', '.join(map(str, some[:5]))}" + (f" and {len(some) - 5} more" if len(some) > 5 else "") if some else ""
    return rows(gone, lambda k, lines: f", {len(lines)} of {had[k]} places" if left[k] and len(lines) < had[k] else ""), rows(new, where)

def changes(before, now):
    if not before:
        return []
    # a repo or a list that one of the two scans couldn't read says nothing about what changed
    partial = {r for d in (before, now) for r in d["summary"].get("incomplete", {})}
    updates = all(d["summary"].get("updates_complete", True) for d in (before, now))
    gone, new = place_changes(before, now)
    was, now = ({k: v for k, v in (things(d) | places).items() if k[0] == "repo" or (k[1] not in partial and (updates or k[0] != "update"))} for d, places in ((before, gone), (now, new)))
    gone_repos, new_repos = ({k[1] for k in a.keys() - b.keys() if k[0] == "repo"} for a, b in ((was, now), (now, was)))
    rows = [{"change": "New", "what": k[0], "repo": k[1], "text": now[k]} for k in now.keys() - was.keys() if k[0] == "repo" or k[1] not in new_repos]
    rows += [{"change": "Gone", "what": k[0], "repo": k[1], "text": was[k]} for k in was.keys() - now.keys() if k[0] == "repo" or k[1] not in gone_repos]
    order = ["repo", "key", "code", "vulnerability", "update", "unlikely key"]
    return sorted(rows, key=lambda c: (c["change"] != "New", order.index(c["what"]), c["repo"].lower(), c["text"]))
