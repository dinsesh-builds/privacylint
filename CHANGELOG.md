# Changelog

## v0.1.0

First version.

- Scans folders for token shapes, open CORS, tracking scripts and sensitive filenames.
- Reads git commit author emails and reports how many are not noreply addresses.
- Never prints the value it found, only the location and a fix.
- `--json` for scripts. Exit 1 on high severity, 0 otherwise, 2 on bad input.
- Five tests, including one that checks a secret is not echoed back.
- `--exclude` for path fragments and `--fail-on` for CI severity thresholds.
- More text suffixes covered, including shell, Terraform, XML and C family files.

The first scan of my own repos found 2 old commit emails in one project and 3 in the other. Those numbers are in the README.
