# PrivacyLint

I wrote this after finding old email addresses in my own commit history. GitHub hides them on the web once you turn on email privacy, but the commits still carry them.

PrivacyLint looks at a folder and prints what it finds. It never prints the secret itself. Just the file, the line and what to do about it.

![PrivacyLint scanning its own repo](docs/cli-output.png)

![Animated PrivacyLint output](docs/demo.svg)

## Try it

```bash
pip install -e .
privacylint .
```

No network call. No upload. No third party packages. It uses Python's standard library and `git` if git is installed.

## What I found in my own repos

I ran it on the two projects I finished first:

| Repo | Files scanned | Finding |
| --- | --- | --- |
| asl-sign-language | 17 | 2 commits with a non noreply author email |
| exam-reminder-ai | 13 | 3 commits with a non noreply author email |

No secrets, no open CORS, no tracking scripts in the working files. The old commit emails are still there. GitHub masks them on the web, and new commits use the noreply address, but history keeps what it keeps.

That is why this tool reports counts instead of values. I did not want a privacy checker that prints the thing it found.

## What it looks for

- Token shapes: `ghp_`, `github_pat_`, `sk-`, `AKIA`, `AIza`, and assigned secrets with a long quoted value.
- Open CORS: `allow_origins=["*"]` and `Access-Control-Allow-Origin: *`.
- Tracking scripts: Google Tag Manager, gtag, Google Analytics, Mixpanel, Hotjar.
- Sensitive filenames: `.env`, `.git-credentials`, `credentials.json`, `*.pem`.
- Commit author emails that are not GitHub noreply addresses.

Each finding has a severity, a location and a short instruction.

## Output

```
PrivacyLint report
Path: /some/folder
Files scanned: 13
High: 0  Medium: 1  Low: 0
[medium] commit email at 3 commits with a non noreply author email (values hidden)
  Enable GitHub email privacy and use the noreply address for new commits.
Verdict: REVIEW
```

Exit status is 1 when a high severity finding exists. Otherwise 0. Bad input gives 2. That makes it usable in CI.

JSON output:

```bash
privacylint . --json
```

Skip paths you know about with `--exclude`. The value is a comma separated list of path fragments.

```bash
privacylint . --exclude tests,docs
```

By default only high severity findings make the command fail. If you want old commit emails to break a build, lower the bar.

```bash
privacylint . --fail-on medium
```

This repo scans itself in CI with `--exclude tests,README.md`. Both contain example patterns that would otherwise flag themselves.

## Performance

I scanned 1,000 small text files in 0.665 seconds on this machine. The tool makes no network calls. See [SECURITY.md](SECURITY.md).

```bash
privacylint /path/to/folder --json
```

Binary files and large files over 2 MB are skipped, so the count is mostly driven by how many text files you have.

## Limits

This is a pattern scan. It will miss secrets with unusual shapes and it can flag harmless text that looks like a key. A clean report says nothing about commits you did not scan, and it will not undo a leak that already happened.

It skips `.git`, virtual environments and build folders. It reads text files up to 2 MB. Binary files get ignored.

If a real secret turns up, rotate it first. Deleting the line comes after.

## Run the tests

```bash
python -m unittest discover -s tests
```

Five tests. One finds a token and checks the report does not echo it. One covers open CORS and analytics. One checks a committed `.env`. One makes sure noreply commits stay quiet. The new one checks that `--exclude` skips a named file.

## Related

[SplitGuard](https://github.com/dinsesh-builds/splitguard) checks data leakage. This one checks privacy leakage.

## License

MIT. See [LICENSE](LICENSE).
