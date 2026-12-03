# Contributing

Thank you for helping. This list decides which firmware Carrier offers to
install, so every change goes through a pull request, review and checks.

## Add or update a firmware

The daily sync copies The Firmware Hub's list. To add a firmware or a new
version, list it on [The Firmware Hub](https://thefirmwarehub.com). The next
sync picks it up and opens a pull request here.

Do not edit the hub entries in `catalog.json` by hand. The next sync
overwrites them.

## Change something here

Open a pull request for these:

- `exclusions.json`: keep an entry out of the list. Give the reason.
- `pinned.json`: an entry that does not come from the hub. It needs a
  stable download URL, a licence that allows the link, and its SHA-256.
- `scripts/`, `tests/`, `docs/` and the workflows.

## Pull requests

- Use a [Conventional Commits](https://www.conventionalcommits.org/) title,
  for example `fix(sync): keep entries with an empty version`. The title
  becomes the commit on `main`.
- The `tests` and `catalog` checks must pass.
- A maintainer must approve the pull request.
- Workflows on a first pull request from a fork run only after a maintainer
  approves them.

## Run the checks

```
python3 -m unittest discover -s tests
tests/test-signing.sh
scripts/verify
```

`scripts/verify` downloads every listed file, so it takes a few minutes.

## Report a problem

- A wrong hash, a broken link or a bad entry: open an issue.
- A security problem, for example in the signing: see `SECURITY.md`.
  Do not open a public issue.
