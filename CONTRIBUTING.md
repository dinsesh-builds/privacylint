# Contributing

Patches and issues are welcome.

## If a finding looks wrong

Tell me the file type, the pattern that fired and what the line actually was. Do not paste the real secret into an issue. A made up example is fine.

## Working on it

```bash
python -m venv .venv
pip install -e .
python -m unittest discover -s tests
```

## Two things I care about

Keep it local. No network calls, no upload, no new dependency without a good reason.

Keep reports value free. If a change makes the tool print the secret it found, that change is a bug.
