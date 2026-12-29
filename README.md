# Vulnt

One command scans every GitHub repo you own and prints a report: leaked keys, risky code, known vulnerabilities (CVEs) and package updates. It only reads your repos. It has no web page, server or database.

## Set up

You need a Mac or Linux, Python 3.11 or newer, Git 2.38 or newer, and these tools. On a Mac, or on Linux with [Homebrew](https://brew.sh):

```sh
brew install python git gh gitleaks osv-scanner
gh auth login
```

The first run installs Semgrep and zizmor into `.venv` in this folder.

## Use

```sh
./vulnt           # scan everything, print the report and save it
./vulnt report    # print the last report again, without scanning
```

Each run saves:

- `reports/2026-12-29_105604.log`: the report. Older ones are kept.
- `results/*.json`: the same data for other tools. Each scan replaces the last one.

Both folders, and the copies of your repos in `work/`, stay on your computer. Git ignores them, and only your user account can open them. If a repo can't be read or a tool fails, the scan stops and keeps the last results.

## What's in the report

| Section | What it shows | Where it comes from |
| --- | --- | --- |
| Summary | Likely keys, vulnerabilities in active repos, updates ready to merge, risky code | The sections below |
| Changes | What is new or gone since the last scan | Your last results |
| Likely and unlikely keys | Every place, in all files and the full history | [Gitleaks](https://github.com/gitleaks/gitleaks) |
| Risky code | Every place, with the rule's own description and link | [Semgrep's public rules](https://github.com/semgrep/semgrep-rules), and [zizmor](https://docs.zizmor.sh) for GitHub Actions workflows |
| Vulnerabilities | The fix, the pull request that has it, and what brings the package in | [OSV-Scanner](https://google.github.io/osv-scanner/) and Renovate's pull requests |
| Vulnerabilities over time | The count on days that packages changed, for the last year | Your Git history and OSV-Scanner |
| Updates | Ready to merge, major, blocked or waiting, and how many vulnerabilities each one fixes | [Renovate](https://docs.renovatebot.com), in repos where it is on |
| Set-up | Renovate, CVE alerts, lock file, checks on changes and pinned actions | The repo's own files |
| Repos, Languages | What was read | Your repos |

A repo is active when a person committed to it in the last 365 days, and parked otherwise. To see what an update fixes, the scan merges it in its own copy only. Nothing on GitHub changes.

There are no checks of its own. Each run downloads the newest Gitleaks and Semgrep rules and CVE lists. Update the other tools with `brew upgrade` and `requirements.txt`.

## Settings

`vulnt.toml` holds every choice the scan makes: repos to skip, how sure a tool must be, when a key is unlikely, files to ignore, how long a repo stays active, and the score that puts a vulnerability in the summary.

## Privacy

- The report and results contain lines of code from your private repos. Read them before you share them, and don't run the scan where the output is public, such as GitHub Actions in a public repo.
- Key values are hidden in the report and results. A scan stops without saving if one is still there.
- CVE lists are downloaded and compared on your computer, so your package names aren't sent anywhere.
- It never runs code from the repos it scans.

## Limits

- It scans the repos that your own account owns, not those of organizations or other people.
- Update reports need the Renovate app that Mend hosts on GitHub, not one you run yourself.
- `pom.xml` and `requirements.txt` list only direct packages, so CVEs in the packages those pull in aren't found.
- What brings a package in is shown for `bun.lock`, `package-lock.json` and `uv.lock`.
- Swift and CocoaPods packages aren't checked.
- A comment such as `gitleaks:allow`, or an ignore file for one of the tools in a scanned repo, still hides findings there.

## Tests

```sh
.venv/bin/python -m pip install pytest
.venv/bin/python -m pytest -q
```

## License

[MIT](LICENSE). The tools and rules that a scan downloads have their own licenses. Semgrep's rules are [for internal use only](https://github.com/semgrep/semgrep-rules/blob/develop/LICENSE), so check them before you offer scans as a service.
