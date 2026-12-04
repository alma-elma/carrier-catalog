# carrier-catalog

The signed firmware list for Carrier, a free iPhone app that installs firmware on the M-VAVE FM-1 over USB MIDI.

Carrier is unofficial. It is not affiliated with M-VAVE. M-VAVE and FM-1 are
trademarks of their owners.

**Firmware list: The Firmware Hub – [thefirmwarehub.com](https://thefirmwarehub.com)**

## What is here

- `catalog.json`: the list that Carrier downloads. Each entry names a
  firmware, its maker and its project page. A downloadable entry also has
  the URL of the maker's release file, its SHA-256 and its size. Entries
  from the hub also have categories, style tags, the maker's description
  and links to try the firmware in a browser. Betas and
  firmware with an unusual flash layout are not in the list.
- `exclusions.json`: entries that the sync keeps out, with the reason.
- `pinned.json`: entries that do not come from the hub.
- `scripts/`: the sync, the verify and the signing scripts.
- `docs/`: the schema and the signing set-up.

This repository hosts no firmware files. Each download URL points to the
maker's own release. To read about a firmware, go to its maker's page in
the `home` field.

## Where the list is published

Carrier reads the list and its signature from GitHub Pages:

- https://alma-elma.github.io/carrier-catalog/catalog.json
- https://alma-elma.github.io/carrier-catalog/catalog.json.sig

`catalog.json.sig` is the Ed25519 signature of `catalog.json`. It is not in
the repository. A workflow signs `catalog.json` and publishes both files
from the same commit on `main`.

## How the list changes

1. Once a day, `scripts/sync` reads The Firmware Hub's `catalog.json`. It
   downloads each new or changed file from the maker's release and checks
   the SHA-256 and the size. A workflow opens a pull request with the
   changes.
2. On each pull request and once a week, `scripts/verify` downloads every
   file again and checks it.
3. After a merge to `main`, a person approves the signing job. The job
   signs `catalog.json` and publishes it.

See `docs/schema.md` for the format and `docs/signing.md` for the keys.

## Licences

- Scripts, workflows and documents: MIT, in `LICENSE`.
- `catalog.json`: CC BY 4.0, in `LICENSE-DATA`. It is adapted from the
  firmware list of The Firmware Hub. `LICENSE-DATA` says what changed.
  The `description` texts are not under CC BY 4.0: they belong to their
  makers. Show each one with its maker's name and a link to its `repo`.
- Each firmware is under its maker's own licence. The `licence` field
  gives it as the hub reports it.
