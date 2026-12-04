# catalog.json format

`schema/catalog.schema.json` is the JSON Schema of this format.
`scripts/verify` checks the same rules, and also that the ids are unique and sorted.

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | The format version. It is `1`. A change that old apps cannot read gets a new number. |
| `sequence` | integer | Goes up by 1 each time the content changes. The app must refuse a catalog with a lower `sequence` than the last one it accepted. |
| `generated` | string | The UTC time of the last change, as `2026-12-03T21:03:00Z`. |
| `source` | object | Where the list comes from, and its licence. |
| `entries` | array | The firmware entries, sorted by `id`. |

### `source`

| Field | Value |
|---|---|
| `url` | `https://thefirmwarehub.com/catalog.json` |
| `home` | `https://thefirmwarehub.com` |
| `attribution` | `Firmware list: The Firmware Hub – thefirmwarehub.com` |
| `licence` | `CC-BY-4.0` |
| `licenceUrl` | `https://creativecommons.org/licenses/by/4.0/` |
| `changes` | A short text that says what this list changes from the hub's list. |

The hub's terms ask for its name and address where people see the list.
Show `attribution` on the list screen and in About.
Where links work, link it to `home`.

## Entries

Each entry has these fields:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | The hub's id, or our own id for an entry from `pinned.json`. Lower case. |
| `name` | string | The firmware's name. |
| `maker` | string | The firmware's maker, as the hub gives it. |
| `home` | string | The maker's project page (HTTPS). |
| `model` | string | Always `FM-1`. |
| `version` | string or null | The version, as the hub gives it. Null when the hub gives none. |
| `date` | string or null | The release date, `YYYY-MM-DD`. Null when it is not known. |
| `beta` | boolean | Always false. `scripts/sync` leaves out every entry that the hub marks beta. The field stays so that apps that read it keep working. |
| `identity` | string | What the package says it is, such as `FM-1_900`. |
| `layout` | `"015"`, `"016"` or null | The flash layout. See below. |
| `chip` | `"new"`, `"old"`, `"any"` or null | Which flash chip the firmware knows. See below. |
| `base` | array of strings | The ids of the firmwares it is built on, such as `["felucca"]`. |
| `licence` | string or null | The licence, as the hub gives it. Null when none is stated. |

An entry can also have these fields. They are for display only.
`scripts/sync` writes all of them for an entry from the hub, with null when the hub gives no value.
The entries from `pinned.json` do not have them.
An app must accept an entry with or without them, and must ignore fields that it does not know.

| Field | Type | Meaning |
|---|---|---|
| `kind` | array of strings, or null | The categories, from the hub's `kind`. At least one. Today's values are `synth`, `groove`, `drums`, `tracker`, `chords`, `dev` and `other`. The hub can add more. Each value is a lower-case word (`^[a-z][a-z0-9-]*$`). The hub gives one value for most entries and a list for a few: the sync always writes a list. |
| `tags` | array of strings, or null | The style tags, from the hub's `vintage`, `ambient` and `generative` flags, in that order. Empty when no flag is true. Each value is a lower-case word, so more tags can come later. |
| `description` | string or null | The maker's card text, from the hub's `what`. At most 2000 characters. See "Card texts" below. |
| `repo` | string or null | The maker's repository, `https://github.com/<owner>/<name>`, from the hub's `repo`. Always present when `description` is present. |
| `play` | string or null | A page that plays the firmware in a browser (HTTPS), from the hub's `play`. |
| `video` | string or null | A demo video (HTTPS), from the hub's `video`. |
| `cheat` | string or null | A cheat sheet or manual (HTTPS), from the hub's `cheat`. |
| `stars` | integer or null | The repository's GitHub stars, as the hub counted them on its last update. |

A hub value of the wrong shape becomes null, and the sync summary names it.
It does not stop the run.
The hub counts `stars` again each day. Thus most daily syncs change `catalog.json`.

### Card texts

The hub's terms: "Card texts and pictures belong to their makers … not under this licence: name each maker and link its repository."
Thus `description` is not under CC BY 4.0. It belongs to the maker.

Where an app shows `description`, it must also show the maker's name (`maker`) and a working link to `repo`, next to the text.
On a screen without links, write out the `repo` address.
`scripts/sync` leaves out `description` when the hub gives no valid `repo`.
This catalog has no card pictures.

An entry also has one of these two fields:

- `download`: an object with `url`, `sha256` and `size`. Carrier can download and install this firmware.
- `link`: an HTTPS URL. Carrier only opens this page. It does not download anything.

### `download`

| Field | Meaning |
|---|---|
| `url` | The maker's file. It is a GitHub release asset (`https://github.com/<owner>/<repo>/releases/download/...`) or a file at a pinned commit (`https://raw.githubusercontent.com/<owner>/<repo>/<40-hex commit>/...`). |
| `sha256` | The SHA-256 of the file, 64 lower-case hex digits. |
| `size` | The size of the file in bytes, at most 4 MiB. |

The app must refuse a file whose size or SHA-256 is different.
Tell the user that the maker changed the file.

For a `download` entry, `layout` and `chip` are never null.
`licence` is one of the licences in the next section.

### `layout`

`scripts/sync` reads the layout from the package's flash image. It uses the same test as Carrier's `FlashAnalysis`:

- `015`: `USR` at `0xEA000`, and `VM` at `0x93000` or `BTIF` at `0xE9000`.
- `016`: `VM` at `0xBA000`, `SEQ64` at `0xDA000` and `BTIF` at `0xEC000`.

The `015` test passes when `VM` is at another address.
Thus `scripts/sync` also compares each region that the test reads with its standard address:

| Layout | `VM` | `BTIF` | `USR` | `SEQ64` |
|---|---|---|---|---|
| `015` | `0x93000` | `0xE9000` | `0xEA000` | |
| `016` | `0xBA000` | `0xEC000` | | `0xDA000` |

If one of these regions is missing or at another address, the entry is left out.
Other regions in the package are not compared.
`STANDARD_REGIONS` in `scripts/catalog_lib.py` holds these addresses.

On 2026-12-03 this rule left out five `015` firmwares. Each has `VM` at another address. `BTIF` and `USR` are standard. The values are from the package's app table:

| id | `VM` address | `VM` length | `BTIF` | `USR` |
|---|---|---|---|---|
| (stock V15) | `0x93000` | `0x56000` | `0xE9000`, `0x1000` | `0xEA000`, `0x12000` |
| `bubba` | `0xE1000` | `0x8000` | `0xE9000`, `0x1000` | `0xEA000`, `0x12000` |
| `loom` | `0x97000` | `0x52000` | `0xE9000`, `0x1000` | `0xEA000`, `0x12000` |
| `playa` | `0xA6000` | `0x43000` | `0xE9000`, `0x1000` | `0xEA000`, `0x12000` |
| `seamonsterchoir` | `0xCE000` | `0x1B000` | `0xE9000`, `0x1000` | `0xEA000`, `0x12000` |
| `yehnah` | `0x97000` | `0x52000` | `0xE9000`, `0x1000` | `0xEA000`, `0x12000` |

In each one, `VM` ends at `0xE9000`, as in the stock layout. Only its start moves.

These firmwares come back when Carrier's `FlashAnalysis` detects their layout and warns about saves before an install.
To let them back in, change this rule. Do the same as for the FM1 Open entries in `exclusions.json`.

A `link` entry has `layout` null unless it is known from another source, because nothing is downloaded.

### `chip`

The hub's `chip` field:

- `new`: the firmware knows the newer flash chip, `0xB36014`.
- `old`: it knows only `0x856014`.
- `any`: it does not check the chip.

The hub's terms forbid installing an `old` firmware on an FM-1 with the newer chip.
Carrier must obey this rule.
Null means that the value is not known. Only a `link` entry can have null.

## Which entries go in

`scripts/sync` reads each FM-1 entry of the hub's list and applies these rules in this order:

1. If the id is in `exclusions.json`, the entry is left out.
2. If the hub marks the entry `beta`, the entry is left out. This applies to entries that would be `link` entries too.
3. If the hub marks the entry `linkOnly`, it becomes a `link` entry.
4. If the release is not a GitHub release, it becomes a `link` entry.
5. If the hub gives no licence, it becomes a `link` entry.
6. If the licence is not one of `GPL-2.0`, `GPL-2.0-only`, `GPL-2.0-or-later`, `GPL-3.0`, `GPL-3.0-only`, `GPL-3.0-or-later`, `MPL-2.0`, `MIT` or `Apache-2.0`, it becomes a `link` entry.
7. All other entries become `download` entries.
8. If the package of a `download` entry has a region at an address that is not standard (see `layout`), the entry is left out. It comes back when Carrier's `FlashAnalysis` detects that layout and warns about saves before an install.

For a `link` entry from the hub, `link` is the hub's release page, or the project page if there is no release page.

The entries in `pinned.json` do not come from the hub.
They are the stock M-VAVE V15 (a download), the stock M-VAVE V16 (a link) and Baud Girl FM-1+VA (a link).
A pinned entry must have `beta` false. A pinned download must have the standard regions. If not, the run stops.
The `why` field in `pinned.json` gives the reason for each value. It is not copied to `catalog.json`.

The hub's SMK-37 firmwares are not in the list. Snoop37 is a candidate for later.

### Downloads

For each new or changed `download` entry, `scripts/sync` does these steps:

1. It finds the release asset with the GitHub API, from the hub's asset ID or release tag.
2. It downloads the file from the maker's release. It never downloads from the hub.
3. It compares the size and the SHA-256 with the hub's values.
4. It reads the package. The package identity must match the hub's. The app files must pass their CRC checks with the chip key `0x980F`.
5. It reads the layout. A layout that is not `015` or `016` stops the run.
6. It compares the regions with the standard addresses. If one is different, the entry is left out. This does not stop the run.

If one check fails, the run stops and does not write `catalog.json`.
To continue, add the entry to `exclusions.json` with a reason.

An entry that is no longer in the hub's list is removed from `catalog.json`.

An entry that rule 8 leaves out is not in `catalog.json`. Thus the next run downloads and checks it again.

## Signature

`catalog.json.sig` is the raw 64-byte Ed25519 signature of the exact bytes of `catalog.json`.
See `docs/signing.md`.
