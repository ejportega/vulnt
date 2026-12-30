"""Run: .venv/bin/python -m pip install pytest && .venv/bin/python -m pytest -q    (the key tests need gitleaks)"""
import datetime, json, random, shutil, string, subprocess
import pytest
from scanner import __main__ as command, code, compare, cves, keys, report, repos as github, scan, setup, tree, updates

BODY = """This PR contains the following updates:

| Package | Change | Age |
|---|---|---|
| [left-pad](https://redirect.github.com/a/left-pad) ([source](https://x.y)) | [`1.0.0` → `1.2.0`](https://renovatebot.com/x) | ![age](x) |

---

### Left pad lets anyone in
[CVE-2026-0001](https://nvd.nist.gov/vuln/detail/CVE-2026-0001) / [GHSA-aaaa-bbbb-cccc](https://github.com/advisories/GHSA-aaaa-bbbb-cccc)

<details>
<summary>More information</summary>

#### Severity
- CVSS Score: 9.8 / 10 (Critical)

</details>
"""
CHOICES = {"broad_rules": ["generic-api-key", "private-key"], "random_enough": 5.0}

def osv(name="left-pad", version="1.0.0", ids=("GHSA-aaaa-bbbb-cccc",), aliases=("CVE-2026-0001",), score="9.8", events=({"introduced": "0"}, {"fixed": "1.2.0"})):
    return {"source": {"path": "/work/repos/demo/web/package-lock.json"}, "packages": [{"package": {"name": name, "version": version, "ecosystem": "npm"}, "groups": [{"ids": list(ids), "aliases": list(aliases), "max_severity": score}],
            "vulnerabilities": [{"id": ids[0], "summary": "Left pad lets anyone in", "affected": [{"package": {"name": name}, "ranges": [{"type": "SEMVER", "events": list(events)}]}]}]}]}

def read(*results):
    packages, found = cves.by_place(list(results), "/work")
    return packages, {place: list(holes.values()) for place, holes in found.items()}

def holes_of(*results):
    return read(*results)[1]["repos/demo"]

def test_vulnerability_row():
    packages, found = read(osv())
    assert packages == {"repos/demo": {("left-pad", "1.0.0")}}
    assert [(h["cve"], h["score"], h["severity"], h["fixed_in"], h["files"]) for h in found["repos/demo"]] == [("CVE-2026-0001", 9.8, "Critical", "1.2.0", ["web/package-lock.json"])]

def test_fix_comes_from_the_range_in_use():
    events = ({"introduced": "0"}, {"fixed": "1.9.5"}, {"introduced": "2.0.0"}, {"fixed": "2.0.10"})
    fix = lambda v: holes_of(osv(version=v, events=events))[0]["fixed_in"]
    assert (fix("1.9.4"), fix("2.0.9")) == ("1.9.5", "2.0.10")
    assert holes_of(osv(events=({"introduced": "0"},)))[0]["fixed_in"] == ""

def test_malicious_package_is_in_the_summary_without_a_score():
    hole = holes_of(osv(ids=("MAL-2026-1",), aliases=(), score=""))[0]
    assert hole["severity"] == "Critical" and cves.malicious_or_bad(hole, 9.0)

def test_pull_request_is_linked_and_only_missing_holes_are_added():
    row = {"repo": "demo", "changes": updates.table_changes(BODY), "link": "https://github.com/me/demo/pull/7"}
    assert row["changes"] == ["left-pad 1.0.0 → 1.2.0"]
    holes = holes_of(osv())
    cves.add_described(row, BODY, holes)
    assert len(holes) == 1 and holes[0]["update"].endswith("/7")
    holes = []
    cves.add_described(row, BODY, holes)
    assert [(h["cve"], h["score"], h["package"], h["fixed_in"]) for h in holes] == [("CVE-2026-0001", 9.8, "left-pad", "1.2.0")]

def test_state_of_an_update():
    state = lambda size="Minor", draft=False, conflicts=False, **checks: updates.state_of({"size": size, "draft": draft, "conflicts": conflicts, "checks": {"failed": 0, "pending": 0, **checks}})
    assert (state(), state("Major"), state(pending=1), state(draft=True), state("Major", failed=1), state(conflicts=True)) == ("Ready to merge", "Major", "Waiting", "Waiting", "Blocked", "Blocked")
    assert updates.state_of({"size": "Minor", "draft": False, "conflicts": False, "checks": None}) == "Checks unknown"

def test_trial_merge_shows_what_an_update_fixes():
    row = {"id": "1", "repo": "demo", "number": 7, "status": "Open", "state": "Ready to merge", "tried": True, "changes": [], "link": "https://github.com/me/demo/pull/7", "security": False, "fixes": 0, "adds": 0, "plans": 0, "plans_security": 0, "title": "x"}
    fixed, left = {"package": "a", "cve": "CVE-1", "ids": ["CVE-1"], "update": ""}, {"package": "b", "cve": "CVE-2", "ids": ["CVE-2"], "update": ""}
    updates.compare([row], {"1": ""}, {"trial/pull~demo~7": {1: left, 2: {"package": "c", "cve": "CVE-3"}}}, {"demo": [fixed, left]})
    assert (row["fixes"], row["adds"], fixed["update"], left["update"]) == (1, 1, row["link"], "")

def test_history_keeps_a_repo_as_it_was_until_its_packages_change():
    rows = cves.history({"a": {"2026-01-01": "x"}, "b": {"2026-01-02": "y"}}, {"trial/day~a~2026-01-01": {1: {"severity": "High"}}, "trial/day~b~2026-01-02": {1: {"severity": "Low"}}}, {"a": [], "b": [{"severity": "Low"}]}, "2026-01-03")
    assert [(r["day"], r["total"], r["high"], r["low"]) for r in rows] == [("2026-01-01", 1, 1, 0), ("2026-01-02", 2, 1, 1), ("2026-01-03", 1, 0, 1)]

def test_long_history_is_thinned_out():
    today = datetime.date(2026, 12, 29)
    assert cves.thin_out({"2020-01-01": "a", "2021-01-01": "b", "2026-02-03": "c"}, today) == {"2025-12-29": "b", "2026-02-03": "c"}
    busy = {(today - datetime.timedelta(n)).isoformat(): str(n) for n in range(100)}
    assert cves.thin_out(busy, today) == {"2026-12-29": "0", "2026-11-30": "29", "2026-10-31": "59", "2026-09-30": "90"}

def test_way_in(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"packages": {"": {"dependencies": {"a": "1"}, "devDependencies": {"t": "1"}}, "node_modules/a": {"version": "1.0.0"}, "node_modules/t": {"version": "2.0.0", "dependencies": {"b": "1"}}, "node_modules/t/node_modules/b": {"version": "1.1.0"}}}))
    assert tree.ways_in(str(lock)) == {("a", "1.0.0"): (["a"], False), ("t", "2.0.0"): (["t"], True), ("b", "1.1.0"): (["t", "b"], True)}
    lock.write_text("not json")
    assert tree.ways_in(str(lock)) == {}

def test_setup(tmp_path):
    files = {"demo/package-lock.json": "{}", "demo/renovate.json": '{"extends": ["github>me/shared"], /* note */}', "shared/default.json": '{"osvVulnerabilityAlerts": true}',
             "demo/.github/workflows/ci.yml": "on: pull_request\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@" + "a" * 40 + "\n"}
    for f, text in files.items():
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text(text)
    got = setup.read(str(tmp_path), "demo", [f[5:] for f in files if f.startswith("demo/")], "On", {("a", "1")})
    assert got == {"setup_alerts": "yes", "setup_lock": "yes", "setup_checks": "yes", "actions": 2, "actions_pinned": 1}

def test_update_size():
    size = lambda *changes, **more: updates.size_of({"status": "Open", "title": "Update x", "major": False, "changes": list(changes), **more})
    assert size("x 1.2.3 → 1.2.4") == "Patch" and size("x 1.2.3 → 1.3.0", "y 1.0.0 → 1.0.1") == "Minor" and size("x v1 → v2") == "Major"
    assert size() == "Minor or patch" and size(title="Lock file maintenance") == "Lock file"

def test_renovate_dashboard_and_setup():
    body = "## Awaiting Schedule\n\n - [ ] <!-- unschedule-branch=renovate/x -->Update x to v2 (`x`, `y`)\n\n## Open\n\n - [ ] <!-- rebase-branch=renovate/z -->[Update z](../pull/3)\n\n## Detected Dependencies\n"
    assert list(updates.waiting(body)) == [("Awaiting Schedule", "Update x to v2", ["x", "y"])]
    setup = "### What to Expect\n<details>\n<summary>Update x to v2</summary>\n\n  - Branch name: `renovate/x`\n  - Upgrade [x](https://x.y) to `2.0.0`\n</details>"
    assert list(updates.planned(setup)) == [("Update x to v2", ["x → 2.0.0"])]

def test_same_lines_from_two_tools_are_one_finding():
    at = {("ci.yml", 3)}
    assert code.merge({("demo", "a"): at}, {("demo", "b"): at}) == {("demo", "a / b"): ("Semgrep, zizmor", at)}
    assert len(code.merge({("demo", "a"): at}, {("demo", "b"): {("ci.yml", 4)}})) == 2

# ---------- keys ----------

def fake_key(seed):
    pick = random.Random(seed)
    return "ghp_" + "".join(pick.choice(string.ascii_letters + string.digits) for _ in range(36))

@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "demo"
    folder.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", folder, "-c", "user.name=T", "-c", "user.email=t@example.com", *a], check=True, capture_output=True)
    git("init", "-q")
    def commit(**files):
        for name, text in files.items():
            (folder / name.replace("__", ".")).write_text(text)
        git("add", "-A"); git("commit", "-qm", "x")
    (tmp_path / "rules.toml").write_text("[extend]\nuseDefault = true\n")
    return folder, tmp_path / "rules.toml", commit

@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks isn't installed")
def test_every_key_is_found_and_hidden(repo):
    folder, rules, commit = repo
    one, two = fake_key(1), fake_key(2)
    commit(a__py=f'first = "{one}"\nsecond = "{two}"\n', b__py=f'copy = "{one}"\n')
    commit(b__py="copy = None\n")
    rows, secrets = keys.key_matches(str(folder), str(rules), CHOICES)
    assert {one, two} <= secrets and [r["kind"] for r in rows] == ["Key", "Key"]
    assert sorted(len(r["places"]) for r in rows) == [1, 2]
    assert {(p["file"], p["latest"]) for r in rows for p in r["places"]} == {("a.py", True), ("b.py", False)}
    assert one not in json.dumps(rows) and two not in json.dumps(rows)

@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks isn't installed")
def test_key_on_another_branch(repo, tmp_path):
    folder, rules, commit = repo
    git = lambda at, *a: subprocess.run(["git", "-C", at, *a], check=True, capture_output=True)
    commit(a__py=f'k = "{fake_key(1)}"\n', b__py=f'k = "{fake_key(2)}"\n')
    git(folder, "branch", "live")
    commit(a__py="k = None\n", b__py="k = None\n")
    git(folder, "checkout", "-q", "live"); commit(b__py="k = None\n"); git(folder, "checkout", "-q", "-")
    git(tmp_path, "clone", "-q", folder, tmp_path / "copy")
    rows, _ = keys.key_matches(str(tmp_path / "copy"), str(rules), CHOICES)
    assert {p["file"]: (p["latest"], p["branches"]) for r in rows for p in r["places"]} == {"a.py": (False, ["live"]), "b.py": (False, [])}

def test_words_for_where_a_key_is():
    still = lambda latest, *branches: report.still({"latest": latest, "branches": list(branches)})
    assert [still(True), still(False), still(False, "a"), still(False, "a", "b"), still(False, *"abc"), still(False, *"abcd")] == ["", "only in the history", "still in the branch a", "still in the branches a and b", "still in the branches a, b and c", "still in 4 branches, such as a and b"]

def test_results_with_a_key_are_never_saved(tmp_path):
    data = {n: [] for n in scan.NAMES} | {"summary": {"note": "abc SECRETVALUE1 def"}}
    with pytest.raises(SystemExit):
        scan.save(data, {"SECRETVALUE1"}, str(tmp_path / "results"))
    assert not (tmp_path / "results").exists()
    scan.save(scan.hide(data, ["SECRETVALUE1"]), {"SECRETVALUE1"}, str(tmp_path / "results"))
    assert scan.load(str(tmp_path / "results"))["summary"]["note"] == "abc •••••••• def"

def test_failed_tool_keeps_the_last_results(monkeypatch, tmp_path):
    monkeypatch.setattr(code.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 2, "", "boom"))
    with pytest.raises(SystemExit, match="boom"):
        code.semgrep_matches(str(tmp_path), ["demo"], "r.yml", str(tmp_path), {}, print)
    with pytest.raises(SystemExit, match="boom"):
        code.workflow_matches(str(tmp_path), {"confidence": ["HIGH"]})

def test_trial_merge_leaves_no_trace_and_sees_conflicts(repo, tmp_path):
    folder, _, commit = repo
    git = lambda at, *a: subprocess.run(["git", "-C", at, "-c", "user.name=T", "-c", "user.email=t@example.com", *a], check=True, capture_output=True, text=True).stdout.strip()
    commit(uv__lock="one\n", x="1\n")
    base = git(folder, "rev-parse", "HEAD")
    for number, text in ((1, "two\n"), (2, "three\n")):
        git(folder, "checkout", "-q", "--detach", base)
        commit(uv__lock=text)
        git(folder, "update-ref", f"refs/pull/{number}/head", "HEAD")
    git(folder, "checkout", "-q", "-B", "main", base)
    copy = tmp_path / "copy"
    git(tmp_path, "clone", "-q", folder, copy)
    row = {"repo": "demo", "number": 1, "conflicts": False, "tried": False}
    assert updates.trial_merge(str(copy), row, str(tmp_path / "out"), pytest.fail) and row["tried"]
    assert (tmp_path / "out/uv.lock").read_text() == "two\n" and (copy / "uv.lock").read_text() == "one\n"
    git(copy, "merge", "-q", git(folder, "rev-parse", "refs/pull/1/head"))
    row = {"repo": "demo", "number": 2, "conflicts": False, "tried": False}
    updates.trial_merge(str(copy), row, str(tmp_path / "out2"), pytest.fail)
    assert row["conflicts"] and not row["tried"] and "refs/vulnt" not in git(copy, "for-each-ref")

# ---------- changes and the report ----------

def results(**more):
    hole = holes_of(osv())[0] | {"repo": "demo", "active": True, "visibility": "Public"}
    match = {"id": "k1", "repo": "demo", "visibility": "Public", "active": True, "kind": "Key", "tool": "Gitleaks", "rule": "github-pat", "file": "a.py", "line": 1, "latest": True, "places": 1, "files": 1, "expires": "", "says": "Found a token", "more": ""}
    return {"summary": {"date": "2026-12-29T10:00:00+08:00", "seconds": 65, "repos": 1, "active": 1, "files": 2, "commits": 1, "packages": 1, "keys": 1, "code": 0, "unlikely": 0, "cves": 1, "cves_active": 1, "pulls": 0, "semgrep_rules": 1, "cve_score": 9.0, "active_days": 365, "ready": 0, "active_critical": 1, "active_high": 0, "active_medium": 0, "active_low": 0, "active_unknown": 0, "warnings": ["w\x1b[31m"], "compared_with": ""},
            "repos": [{"repo": "demo", "visibility": "Public", "fork": False, "last": "2026-12-28", "files": 2, "commits": 1, "packages": 1, "keys": 1, "code": 0, "cves": 1, "renovate": "On", "active": True, "setup_alerts": "yes", "setup_lock": "yes", "setup_checks": "no", "actions": 4, "actions_pinned": 0}],
            "matches": [match], "places": [{"match_id": "k1", "file": "a.py", "line": 1, "latest": True, "code": 'x = "••••••••"', "date": "2026-12-28", "link": ""}], "cves": [hole], "pulls": [], "history": [], "types": [], "changes": []} | more

def test_changes():
    now, before = results(), results(matches=[], cves=[])
    assert compare.changes(None, now) == []
    assert [(c["change"], c["what"]) for c in compare.changes(before, now)] == [("New", "key"), ("New", "vulnerability")]
    assert compare.changes(now, results(repos=[], matches=[], cves=[])) == [{"change": "Gone", "what": "repo", "repo": "demo", "text": "demo"}]

def test_report():
    text = report.render(results(changes=[{"change": "Gone", "what": "repo", "repo": "old", "text": "old"}]))
    top = text.split("CHANGES")[0]
    assert "1 likely key\n    demo (public): github-pat in a.py, line 1" in top
    assert "1 known vulnerability in active repos: 1 critical\n    demo: left-pad 1.0.0, score 9.8, fixed in 1.2.0" in top
    assert "1 repo no longer in your GitHub list: old" in top and "0 of 4" in text and "Fix: 1.2.0, no pull request yet" in text and "\x1b" not in text

# ---------- one repo, or an organization ----------

def test_command_line():
    for args, wanted in (([], (False, "")), (["report"], (True, "")), (["--org", "acme"], (False, "acme")), (["report", "--org=acme"], (True, "acme")), (["acme/web.js"], (False, "acme/web.js")),
                         (["report", "acme/.github"], (True, "acme/.github")), (["--org", "acme/web"], (False, "acme/web")), (["report", "--org", "acme/web"], (True, "acme/web")), (["https://github.com/acme/web/"], (False, "acme/web")), (["git@github.com:acme/web.git"], (False, "acme/web"))):
        assert command.read(args) == wanted
    for wrong in (["--org"], ["--org", ""], ["--org", "../x"], ["--org", "a/b/c"], ["nonsense"], ["--help"], ["a/.."], ["../a"], ["a/b/c"], ["a/b", "c/d"], ["a/b", "--org", "c"]):
        with pytest.raises(SystemExit):
            command.read(wrong)

def test_each_target_keeps_its_own_folder():
    assert [scan.folder_for("/v", t) for t in ("", "Acme", "Acme/Web")] == ["/v", "/v/orgs/acme", "/v/repos/acme/web"]

def test_one_repo(monkeypatch):
    monkeypatch.setattr(github, "gh", lambda path, *a: {"name": "web", "owner": {"login": "Acme"}, "html_url": "u", "private": True, "fork": False} if path == "repos/acme/web" else None)
    assert github.discover_one("acme/web") == ("Acme", {"web": {"repo": "web", "url": "u", "visibility": "Private", "fork": False}})
    with pytest.raises(SystemExit, match="acme/none"):
        github.discover_one("acme/none")

def test_organization_repos(monkeypatch):
    asked = []
    def gh(path, *args):
        asked.append(path)
        page = int(args[-1].split("=")[1]) if args else 0
        return {"orgs/acme": {"login": "Acme"}, "orgs/acme/repos": [{"name": f"r{page}-{i}", "html_url": "u", "private": True, "fork": False} for i in range(100 if page == 1 else 2)]}.get(path)
    monkeypatch.setattr(github, "gh", gh)
    owner, repos = github.discover_org("acme", ["r2-0"])
    assert owner == "Acme" and len(repos) == 101 and "user/repos" not in asked
    with pytest.raises(SystemExit, match="nobody"):
        github.discover_org("nobody")

def test_report_names_the_target():
    data = results()
    assert report.render(data).startswith("VULNT REPORT\n")
    data["summary"]["target"] = "Acme"
    assert report.render(data).startswith("VULNT REPORT: Acme\n")
