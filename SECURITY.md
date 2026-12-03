# Security

Carrier installs the firmware that this list names. A wrong entry can put
bad firmware on a unit, so we treat these as security problems:

- a way to publish a `catalog.json` that Carrier accepts without our
  signing key
- a way to change a listed file without the SHA-256 check failing
- a way to merge to `main` or run the signing job without review
- a leaked signing key

## Report a problem

Use GitHub's private reporting:
[Report a vulnerability](https://github.com/alma-elma/carrier-catalog/security/advisories/new).
Do not open a public issue.

Say what you found, how to repeat it and what it affects. We answer within
7 days.

## If a listed firmware is harmful

If a listed file damages units or is not what its maker released, report
it privately in the same way. We add it to `exclusions.json` and publish a
new signed list.
