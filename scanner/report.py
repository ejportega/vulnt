"""Turns the results into the report log: plain text, the same in the terminal and in the file."""
import datetime, re, textwrap
from itertools import groupby
from .cves import LEVELS, malicious_or_bad
from .updates import STATES

clean = lambda s: re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(s))  # text from a repo can't control the terminal
n = lambda count, word: f"{count:,} {word if count == 1 else word[:-1] + 'ies' if re.search('[^aeiou]y$', word) else word + 'es' if word.endswith('ch') else word + 's'}"

def table(heads, rows):
    rows = [[clean(c) for c in r] for r in rows]
    wide = [max(len(r[i]) for r in [heads, *rows]) for i in range(len(heads))]
    number = [all(re.fullmatch(r"[\d,]*", r[i]) for r in rows) for i in range(len(heads))]
    line = lambda r: "  " + "  ".join(c.rjust(w) if num else c.ljust(w) for c, w, num in zip(r, wide, number)).rstrip()
    return [line(heads), "  " + "  ".join("-" * w for w in wide), *map(line, rows)]

def by_package(holes):
    """One row per package version in a repo, worst first."""
    groups = {}
    for h in holes:
        groups.setdefault((h["repo"], h["package"], h["version"]), []).append(h)
    return sorted(groups.values(), key=lambda g: (not any(h["cve"].startswith("MAL-") for h in g), -max(h["score"] or 0 for h in g), g[0]["repo"].lower(), g[0]["package"]))

def version_key(v):
    return [int(x) for x in re.findall(r"\d+", v)]

def score(group):
    top = max((h["score"] for h in group if h["score"] is not None), default=None)
    return "malicious" if any(h["cve"].startswith("MAL-") for h in group) else "-" if top is None else str(top)

def fix(group):
    fixes = [h["fixed_in"] for h in group]
    return max(fixes, key=version_key) if all(fixes) else "partly, " + max(fixes, key=version_key) if any(fixes) else "no fix yet"

def worst(group):
    top = min(group, key=lambda h: (not h["cve"].startswith("MAL-"), -(h["score"] or 0), h["cve"]))["cve"]
    return top if len(group) == 1 else f"{top} and {len(group) - 1} more"

def still(p):
    """Where a key is, when the main branch no longer has it."""
    some = p.get("branches") or []
    if p["latest"] or not some:
        return "" if p["latest"] else "only in the history"
    return "still in " + (f"{len(some)} branches, such as {some[0]} and {some[1]}" if len(some) > 3 else f"the branch{'es' * (len(some) > 1)} " + " and ".join(filter(None, [", ".join(some[:-1]), some[-1]])))

def number_of(link):
    return "#" + link.rsplit("/", 1)[1] if "/pull/" in link else ""

def mix(counts):
    """'2 high and 1 medium'"""
    parts = [f"{c:,} {l.lower()}" for l, c in zip(LEVELS, counts) if c]
    return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)

def checks_in_words(p):
    c = p["checks"]
    if c is None:
        return "checks could not be read"
    return ", ".join(f"{c[w]} {w}" for w in ("failed", "pending", "passed") if c[w]) or "no checks"

def render(d):
    s, out = d["summary"], []
    here = "" if "/" in s.get("target", "") else "active repos"  # a scan of one repo doesn't need to say where
    when = lambda t: datetime.datetime.fromisoformat(t).strftime("%d %b %Y, %H:%M")
    say = lambda *lines: out.extend(map(clean, lines))
    def wrap(text, indent):
        out.extend(textwrap.wrap(clean(text), 110, initial_indent=indent, subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
    def section(title, note=""):
        out.extend(["", "", title.upper(), "=" * len(title)])
        if note:
            wrap(note, "")
            out.append("")
    places = {}
    for p in d["places"]:
        places.setdefault(p["match_id"], []).append(p)
    opened = [p for p in d["pulls"] if p["status"] == "Open"]
    by_id = {p["link"]: p for p in opened}

    say("VULNT REPORT" + (f": {s['target']}" if s.get("target") else ""), f"{when(s['date'])}   {n(s['repos'], 'repo')}   took {s['seconds'] // 60}m {s['seconds'] % 60}s")

    keys = [m for m in d["matches"] if m["kind"] == "Key"]
    active = [h for h in d["cves"] if h["active"]]
    bad = by_package([h for h in active if malicious_or_bad(h, s["cve_score"])])
    lost = [c for c in d["changes"] if c["what"] == "repo" and c["change"] == "Gone"]
    levels = mix([s[f"active_{l.lower()}"] for l in LEVELS])
    section("Summary")
    say(f"  {n(s['keys'], 'likely key')}")
    for m in keys:
        say(f"    {m['repo']} ({m['visibility'].lower()}): {m['rule']} in {m['file']}, line {m['line']}" + ("" if m["latest"] else f", commit {m['commit']}, {still(m)}"))
    say(f"  {n(s['cves_active'], 'known vulnerability')}{here and f' in {here}'}" + (f": {levels}" if levels else ""))
    for g in bad:
        update = number_of(g[0]["update"])
        say(f"    {g[0]['repo']}: {g[0]['package']} {g[0]['version']}, score {score(g)}, fixed in {fix(g)}" + (f", in pull request {update}" if update else ""))
    say(f"  {n(s['ready'], 'update')} ready to merge")
    for p in opened:
        if p["state"] == "Ready to merge" or p["fixes"] or p["security"]:
            say(f"    {p['repo']} #{p['number']}: {p['title']}" + (" [security]" if p["security"] else "") + (f", fixes {n(p['fixes'], 'vulnerability')}" if p["fixes"] else "") + ("" if p["state"] == "Ready to merge" else f" ({p['state'].lower()})"))
    say(f"  {n(s['code'], 'place')} with risky code")
    if lost:
        say(f"  {n(len(lost), 'repo')} no longer in your GitHub list: {', '.join(c['repo'] for c in lost)}")
    say("", f"  Read {n(s['files'], 'file')}, {n(s['commits'], 'commit')} and {n(s['packages'], 'package')}." + ("" if "/" in s.get("target", "") else f" {s['active']} of {s['repos']} repos are active: a person committed in the last {s['active_days']} days."))

    section("Changes" + (f" since {when(s['compared_with'])}" if s["compared_with"] else ""))
    if not s["compared_with"]:
        say("  This is the first scan, so there is nothing to compare with.")
    elif not d["changes"]:
        say("  Nothing changed.")
    for c in d["changes"]:
        say(f"  {c['change'].upper():<5}{c['what']:<14}{c['repo']}" + (f": {c['text']}" if c["what"] != "repo" else ""))

    for title, kind, note in (("Likely keys", "Key", "Found by Gitleaks in all files and the full history. The values are hidden. A key that was ever committed can still be read from the history, so revoke it even if the file is gone."),
                              ("Risky code", "Code", "Found by Semgrep and zizmor in the latest version of each repo. The descriptions are theirs."),
                              ("Unlikely keys", "Unlikely key", "These match a key pattern, but the text isn't random enough or the token has expired.")):
        section(title, note)
        found = {}
        for m in d["matches"]:
            if m["kind"] == kind:
                found.setdefault(m["rule"], []).append(m)
        for rule, ms in found.items():
            say(*[""] * (rule != next(iter(found))), f"  {rule}  [{ms[0]['tool']}]  {n(sum(m['places'] for m in ms), 'place')}")
            wrap(ms[0]["says"], "  ")
            if ms[0]["more"]:
                say(f"  {ms[0]['more']}")
            for m in ms:
                say(f"    {m['repo']} ({m['visibility'].lower()})" + (f", expired {m['expires']}" if m["expires"] and kind == "Unlikely key" else ""))
                for p in places[m["id"]]:
                    say(f"      {p['file']}:{p['line']}  {p['date']}" + ("" if p["latest"] else f"  commit {p.get('commit', '')}, {still(p)}"), f"        {p['code']}")
        if not found:
            say("  None found.")

    section("Vulnerabilities" + (here and f" in {here}"), "One entry per package, worst first. Found by OSV-Scanner. Every CVE is listed in results/cves.json.")
    for g in by_package(active):
        first, update = g[0], by_id.get(next((h["update"] for h in g if h["update"]), ""))
        count = mix([sum(h["severity"] == l for h in g) for l in LEVELS])
        say(f"  {first['repo']}: {first['package']} {first['version']}  score {score(g)}, {count}" + ("  [development only]" if first["development"] else ""))
        say(f"      {worst(g)}" + (f": {clean(first['title'])}" if len(g) == 1 and first["title"] else ""))
        fixes = fix(g)
        say(f"      Fix: {fixes}" + (f", in pull request #{update['number']}" if update else "" if fixes == "no fix yet" else ", no pull request yet"))
        if len(first["way"]) > 1:
            say(f"      Comes with: {' > '.join(first['way'][:-1])}")
    if not active:
        say("  None found.")
    if len(d["history"]) > 1:
        section("Vulnerabilities over time", (f"{here.capitalize()} over the last year, on days" if here else "Over the last year, on days") + " their packages changed, judged by what is known today.")
        out.extend(table(["Day", "Total", *LEVELS], [[h["day"], f"{h['total']:,}", *(f"{h[l.lower()]:,}" for l in LEVELS)] for h in d["history"]]))
    parked = [r for r in d["repos"] if not r["active"] and r["cves"]]
    if parked:
        section("Vulnerabilities in parked repos", f"No person has committed to these in the last {s['active_days']} days.")
        out.extend(table(["Repo", "Total", *LEVELS], [[r["repo"], f"{r['cves']:,}", *(f"{r['cves_' + l.lower()]:,}" for l in LEVELS)] for r in sorted(parked, key=lambda r: -r["cves"])]))

    section("Updates from Renovate")
    for state in STATES:
        mine = [p for p in opened if p["state"] == state]
        if mine:
            say(f"  {state}")
        for p in mine:
            say(f"    {p['repo']} #{p['number']}: {p['title']}" + (" [security]" if p["security"] else ""))
            about = [p["size"], checks_in_words(p), f"opened {p['opened']}"] + (["draft"] if p["draft"] else []) + (["conflicts with the main branch"] if p["conflicts"] else [])
            say(f"      {', '.join(about)}")
            if p["fixes"] or p["adds"]:
                say("      " + ", ".join([f"fixes {n(p['fixes'], 'vulnerability')}"] * bool(p["fixes"]) + [f"adds {n(p['adds'], 'vulnerability')}"] * bool(p["adds"])))
            if p["checks"] and p["checks"]["failing"]:
                say(f"      Failed: {', '.join(p['checks']['failing'])}")
            elif p["checks"] and p["checks"]["waits_for"]:
                say(f"      Waits for: {p['checks']['waits_for']}")
    if not opened:
        say("  No open updates.")
    setups = [p for p in d["pulls"] if p["status"] == "Setup"]
    if setups:
        say("", "  Setup pull request not merged")
        for p in setups:
            say(f"    {p['repo']} #{p['number']}: then opens {n(p['plans'], 'update')}" + (f", {p['plans_security']} for security" if p["plans_security"] else ""))
    later = [p for p in d["pulls"] if p["status"] not in ("Open", "Setup", "After setup")]
    if later:
        say("", "  No pull request yet")
        for p in later:
            say(f"    {p['repo']}: {p['title']} ({p['status'].lower()})")

    section("Set-up" + (here and f" of {here}"), "CVE alerts is Renovate's osvVulnerabilityAlerts setting. Pinned actions use a fixed commit. A dash means the repo doesn't need it." + (" Unknown means that it may be set in a shared config in another repo." if any(r["setup_alerts"] == "unknown" for r in d["repos"]) else ""))
    out.extend(table(["Repo", "Renovate", "CVE alerts", "Lock file", "Checks on changes", "Pinned actions"],
                     [[r["repo"], r["renovate"], r["setup_alerts"], r["setup_lock"], r["setup_checks"], f"{r['actions_pinned']} of {r['actions']}" if r["actions"] else "-"] for r in d["repos"] if r["active"]]))

    section("Repos")
    for title, wanted in (("Active", True), ("Parked", False)):
        mine = [r for r in d["repos"] if r["active"] == wanted]
        if mine:
            say(f"  {title}", "")
            out.extend(table(["Repo", "Visibility", "Last work", "Files", "Commits", "Packages", "Keys", "Risky code", "CVEs", "Renovate"],
                             [[r["repo"] + (" (fork)" if r["fork"] else ""), r["visibility"], r["last"] or "-", *(f"{r[k]:,}" for k in ("files", "commits", "packages", "keys", "code", "cves")), r["renovate"]] for r in mine]))
            say("")
    out.pop()
    section("Languages", f"Semgrep used {n(s['semgrep_rules'], 'security rule')}. A language with 0 rules isn't checked for risky code.")
    out.extend(table(["Language", "Files", "Repos", "Rules"], [[t["type"], f"{t['files']:,}", str(t["repos"]), str(t["rules"])] for t in d["types"]]))
    if s["warnings"]:
        section("Could not be checked in full")
        say(*(f"  - {w}" for w in s["warnings"]))
    return "\n".join(out) + "\n"
