# Vulnt

**Find out what's vulnerable in every GitHub repo you own, and which fixes are ready to merge.**

Vulnt is short for *vuln* + *n't*. One command scans all your repos for leaked keys, risky code and vulnerable packages. Then it checks which open updates fix them.

![A Vulnt report for three made-up repos. It lists a leaked key, three known vulnerabilities and two updates that are ready to merge.](docs/report.svg)

<p align="center"><sub>Made-up repos. <a href="docs/sample-report.log">Read the full sample report</a>.</sub></p>

## Quick start

You need a Mac or Linux. With [Homebrew](https://brew.sh):

```sh
brew install python git gh gitleaks osv-scanner
gh auth login

git clone https://github.com/enqop/vulnt
cd vulnt
./vulnt
```

There's nothing to configure: Vulnt finds your repos through your GitHub sign-in. The first run takes longer, because it installs Semgrep and zizmor into this folder and copies your repos.

<details>
<summary>Without Homebrew</summary>

Install Python 3.11 or newer, Git 2.38 or newer, the [GitHub CLI](https://cli.github.com), [Gitleaks](https://github.com/gitleaks/gitleaks#installing) 8.25 or newer and [OSV-Scanner](https://google.github.io/osv-scanner/installation/) 2.

</details>

## Why use it

- **It covers all your repos.** New ones are included on the next run, and so are the old ones you forgot about.
- **It shows the fix, not only the problem.** Vulnt merges each [Renovate](https://docs.renovatebot.com) pull request in a local copy and scans the result. You see how many vulnerabilities it fixes, and whether it's ready, blocked or waiting.
- **It explains where a vulnerable package comes from.** You see which package brings it in, and whether you only use it in development.
- **It shows what changed.** Each report lists what's new or gone since the last scan.
- **Your code stays with you.** The scanners run on your computer. No code or package names are sent to a scanning service.

## What it checks

| Looks for | Where | With |
| --- | --- | --- |
| Leaked keys and passwords | All files and the full Git history | [Gitleaks](https://github.com/gitleaks/gitleaks) |
| Risky code | The latest version of each repo | [Semgrep](https://github.com/semgrep/semgrep) and its [public security rules](https://github.com/semgrep/semgrep-rules) |
| Unsafe workflows | GitHub Actions files | [zizmor](https://docs.zizmor.sh) |
| Known vulnerabilities | Lock files and package lists | [OSV-Scanner](https://google.github.io/osv-scanner/) and [OSV.dev](https://osv.dev) |
| Updates and their fixes | Open pull requests | [Renovate](https://docs.renovatebot.com), in repos where it's on |

Vulnt has no rules of its own. Each scan downloads the newest Gitleaks and Semgrep rules and vulnerability lists.

The report also shows your vulnerabilities over the last year, and which active repos lack Renovate, a lock file, checks on pull requests or pinned actions.

## Commands and files

```sh
./vulnt                   # scan everything, print the report and save it
./vulnt owner/repo        # scan one repo only
./vulnt --org name        # scan an organization's repos
./vulnt report            # print the last report again, without scanning
```

To print the last report of one repo or an organization, add it: `./vulnt report owner/repo` or `./vulnt report --org name`.

One repo can be anyone's, as long as your GitHub sign-in can read it. Only that repo is downloaded. For an organization, Vulnt downloads every repo there that you can read, so the first scan can take a while.

| Folder | What's in it |
| --- | --- |
| `reports/` | Every report, as a dated `.log` file |
| `results/` | The last scan as JSON, for your own scripts |
| `work/` | Copies of your repos, the rules and the vulnerability lists |

A single repo has its own three folders in `repos/<owner>/<repo>/`, and an organization in `orgs/<name>/`, so they never replace your full scan. Git ignores all of these folders, and only your user account can open them. If a repo can't be read or a scanner fails, Vulnt stops and keeps the last results.

## Settings

The defaults work without changes. To adjust them, edit [`vulnt.toml`](vulnt.toml):

- repos to skip
- how sure Semgrep and zizmor must be
- when a key counts as unlikely
- files to ignore
- how long a repo counts as active after its last commit (365 days)
- the score that puts a vulnerability in the summary (9.0)

## Privacy

- Vulnt only reads from GitHub. It never pushes, merges or comments, and it never runs code from the repos it scans.
- For a key that isn't on the main branch any more, the report says which other branches still have it, or that it's only in the history. Revoke it either way, because anyone who can read the repo can read its history.
- Likely keys are hidden in the report and results. If one is still there, Vulnt stops without saving.
- **Reports contain lines of your private code.** Read one before you share it, and don't run Vulnt where the output is public, such as GitHub Actions in a public repo.

## Limits

- A full scan covers the repos that your own account owns. Scan organizations and other people's repos by name.
- It reads updates from the Renovate app that Mend hosts on GitHub, not one you run yourself.
- `pom.xml` and `requirements.txt` list only direct packages, so vulnerabilities in the packages those bring in aren't found.
- It shows what brings a package in for `bun.lock`, `package-lock.json`, `npm-shrinkwrap.json` and `uv.lock`.
- It doesn't check Swift and CocoaPods packages.
- A comment such as `gitleaks:allow`, or a scanner's ignore file in one of your repos, still hides findings there.

## Work on Vulnt

After the first run, run the tests with:

```sh
.venv/bin/python -m pip install pytest
.venv/bin/python -m pytest -q
```

Found a bug or a wrong result? [Open an issue](https://github.com/enqop/vulnt/issues), but leave out private code and keys.

## License

[MIT](LICENSE). The scanners and rules have their own licenses. [Semgrep's rules](https://semgrep.dev/legal/rules-license) are only for your own internal use, so you can't offer them to others as a service.
