# SPDX-License-Identifier: MIT
# Shared code for scripts/sync and scripts/verify. Python 3 standard library only.
#
# The package reader is ported from Carrier's FirmwarePackageFormat.swift,
# FlashFiles.swift and FlashCipher.swift, which are ported from M-Flasher
# web/lib/formats.js (MIT).

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

USER_AGENT = "carrier-catalog-sync (+https://github.com/alma-elma/carrier-catalog)"
HUB_URL = "https://thefirmwarehub.com/catalog.json"
HUB_HOME = "https://thefirmwarehub.com"
HUB_ATTRIBUTION = "Firmware list: The Firmware Hub – thefirmwarehub.com"
SCHEMA_VERSION = 1
MODEL = "FM-1"
CHIP_KEY = 0x980F
MAX_PACKAGE = 4 * 1024 * 1024

# Licences that allow Carrier to download the file from the maker's release.
# The hub's own strings, as its "lic" field gives them. Anything else is a
# link only.
DOWNLOAD_LICENCES = {
    "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
    "MPL-2.0", "MIT", "Apache-2.0",
}

RELEASE_TAG_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/releases/tag/(.+)$")
RELEASE_ASSET_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/releases/download/[^?#]+$")
PINNED_RAW_URL = re.compile(r"^https://raw\.githubusercontent\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[0-9a-f]{40}/[^?#]+$")


class CatalogError(Exception):
    pass


# --- HTTP -----------------------------------------------------------------

def http_get(url, headers=None, limit=MAX_PACKAGE, tries=3):
    """The body at url. Follows redirects. Refuses bodies over limit."""
    h = {"User-Agent": USER_AGENT}
    h.update(headers or {})
    last = None
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
                if not r.geturl().startswith("https://"):
                    raise CatalogError(f"{url}: redirected to a non-HTTPS URL")
                body = r.read(limit + 1)
                if len(body) > limit:
                    raise CatalogError(f"{url}: larger than {limit} bytes")
                return body
        except urllib.error.HTTPError as e:
            # 404 and 410 will not change on a retry.
            if e.code in (404, 410):
                raise CatalogError(f"{url}: HTTP {e.code}") from None
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = str(e)
        time.sleep(2 * (attempt + 1))
    raise CatalogError(f"{url}: {last}")


def github_api(path, token=None):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return json.loads(http_get("https://api.github.com" + path, headers=headers, limit=8 * 1024 * 1024))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# --- Package reader -------------------------------------------------------

_BLOCK, _KEEP, _SENTINEL = 48, 47, 0x7D
_BOOT_END = 0x4000  # SafetyPolicy.bootArea.end: the app area starts here.
_SECTOR = 0x1000


def _crc16_bitwise(data, crc=0):
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


_CRC_TABLE = [_crc16_bitwise([0], i << 8) for i in range(256)]


def crc16(data, crc=0):
    """CRC-16/XMODEM, as JieLi chips use it."""
    t = _CRC_TABLE
    for b in data:
        crc = ((crc << 8) & 0xFFFF) ^ t[(crc >> 8) ^ b]
    return crc


def enc(data, key):
    """JieLi's ENC cipher. It is its own inverse."""
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = b ^ (key & 0xFF)
        key = ((key << 1) & 0xFFFF) ^ (0x1021 if key & 0x8000 else 0)
    return bytes(out)


def _u16(b, a):
    return b[a] | b[a + 1] << 8


def _u32(b, a):
    return b[a] | b[a + 1] << 8 | b[a + 2] << 16 | b[a + 3] << 24


def parse_package(raw):
    """(identity, files) of a .fwsc package. files: list of (name, type, crc, data)."""
    if len(raw) < 0x1000:
        raise CatalogError("not a .fwsc package: too short")
    n = 0
    while n < 20 or raw[n * _BLOCK + _KEEP] == _SENTINEL:
        n += 1
        if (n + 1) * _BLOCK > len(raw):
            raise CatalogError("not a .fwsc package")
    identity = ""
    for i in range(n):
        m = raw[i * _BLOCK + _KEEP]
        if m == _SENTINEL:
            break
        identity += chr((m - (i + 1)) & 0xFF)
    image = b"".join(raw[i * _BLOCK:i * _BLOCK + _KEEP] for i in range(n)) + raw[n * _BLOCK:]
    head = enc(image[:0x40], 0xFFFF)
    if crc16(head[2:]) != _u16(head, 0):
        raise CatalogError("package header CRC fails")
    count = _u16(head, 8)
    if 0x40 + 0x50 * count > len(image):
        raise CatalogError("package file list is outside the image")
    if crc16(image[0x40:0x40 + 0x50 * count]) != _u16(head, 2):
        raise CatalogError("package file list CRC fails")
    files = []
    for i in range(count):
        e = enc(image[0x40 + i * 0x50:0x40 + (i + 1) * 0x50], 0xFFFF)
        off, size = _u32(e, 8), _u32(e, 12)
        if off + size > len(image):
            raise CatalogError("package file is outside the image")
        name = e[0x40:].split(b"\0")[0].decode("latin-1")
        files.append((name, _u16(e, 0), _u16(e, 4), image[off:off + size]))
    return identity, files


def flash_image(files):
    """flash.bin, checked: type 0, its CRC, whole sectors past the boot area."""
    found = [f for f in files if f[0] == "flash.bin"]
    if not found or found[-1][1] != 0:
        raise CatalogError("package has no flash.bin")
    _, _, crc, data = found[-1]
    if crc16(data) != crc:
        raise CatalogError("flash.bin CRC fails")
    if len(data) <= _BOOT_END or len(data) % _SECTOR:
        raise CatalogError(f"unexpected flash.bin size {len(data)}")
    return data


# The key schedule of enc is linear over GF(2), so the 32-byte keystream of
# any key is the XOR of the keystreams of its bits. This makes reading the
# app area fast enough in pure Python.
_LINE_BASIS = [int.from_bytes(enc(bytes(32), 1 << i), "big") for i in range(16)]


def _line_keystream(key):
    ks = 0
    for i in range(16):
        if key >> i & 1:
            ks ^= _LINE_BASIS[i]
    return ks


def _app_read(flash, offset, count, key):
    a = offset - offset % 32
    out = bytearray()
    while a < offset + count:
        s = _BOOT_END + a
        if s + 32 > len(flash):
            break
        line = int.from_bytes(flash[s:s + 32], "big") ^ _line_keystream(key ^ ((a >> 2) & 0xFFFF))
        out += line.to_bytes(32, "big")
        a += 32
    skip = offset % 32
    return bytes(out[skip:skip + count])


def app_table(flash, key=CHIP_KEY):
    out = []
    for i in range(16):
        r = _app_read(flash, 32 * i, 32, key)
        if len(r) != 32 or crc16(r[2:32]) != _u16(r, 0):
            break
        out.append({"crc": _u16(r, 2), "address": _u32(r, 4), "length": _u32(r, 8),
                    "attribute": r[12], "name": r[16:32].split(b"\0")[0].decode("latin-1")})
    return out


def app_files_ok(flash, key=CHIP_KEY):
    """True when the app area lists files and every file's CRC matches."""
    files = [e for e in app_table(flash, key) if e["attribute"] == 0x82]
    if not files:
        return False
    for e in files:
        if _BOOT_END + e["address"] + e["length"] > len(flash):
            return False
        if crc16(_app_read(flash, e["address"], e["length"], key)) != e["crc"]:
            return False
    return True


def regions(flash, key=CHIP_KEY):
    """{name: address} of the flash regions in the app area's table."""
    return {e["name"]: e["address"] for e in app_table(flash, key) if e["attribute"] in (0x12, 0x92)}


# The regions that layout_of reads, at their address in each layout. A
# download with one of them missing or moved is left out of the catalog. It
# can come back when Carrier's FlashAnalysis detects its layout and warns
# about saves before an install (docs/schema.md).
STANDARD_REGIONS = {
    "015": {"VM": 0x93000, "BTIF": 0xE9000, "USR": 0xEA000},
    "016": {"VM": 0xBA000, "SEQ64": 0xDA000, "BTIF": 0xEC000},
}


def layout_of(flash, key=CHIP_KEY):
    """'015' or '016' for the two FM-1 layouts, else None.

    The same test as the FM-1 layout evidence in Carrier's FlashAnalysis, so
    the catalog agrees with the app. The 015 test passes with VM at another
    address. odd_regions finds those firmwares."""
    r = regions(flash, key)
    vm, btif, usr, seq = r.get("VM"), r.get("BTIF"), r.get("USR"), r.get("SEQ64")
    if (vm == 0x93000 or btif == 0xE9000) and usr == 0xEA000:
        return "015"
    if vm == 0xBA000 and seq == 0xDA000 and btif == 0xEC000:
        return "016"
    return None


def odd_regions(flash, layout, key=CHIP_KEY):
    """The regions in STANDARD_REGIONS[layout] that are missing or at another
    address, as text such as 'VM at 0x97000, not 0x93000'. Empty for a
    standard layout and for layout None."""
    if layout is None:
        return []
    r = regions(flash, key)
    out = []
    for name, want in STANDARD_REGIONS[layout].items():
        if name not in r:
            out.append(f"no {name} region")
        elif r[name] != want:
            out.append(f"{name} at 0x{r[name]:X}, not 0x{want:X}")
    return out


def check_package(raw):
    """(identity, layout, odd) of a package that Carrier can install. odd is
    odd_regions for the layout. Raises if the package fails a check."""
    identity, files = parse_package(raw)
    flash = flash_image(files)
    if not app_files_ok(flash):
        raise CatalogError(f"{identity}: app files do not check out under chip key 0x{CHIP_KEY:04X}")
    layout = layout_of(flash)
    return identity, layout, odd_regions(flash, layout)


def identity_model(identity):
    return identity.rsplit("_", 1)[0] if "_" in identity else identity


# --- Catalog format -------------------------------------------------------

ENTRY_FIELDS = ["id", "name", "maker", "home", "model", "version", "date", "beta", "identity",
                "layout", "chip", "base", "licence"]
# Fields that an entry may leave out. scripts/sync writes all of them for a
# hub entry, null when the hub gives no value. Pinned entries leave them out.
# Apps that do not know them ignore them.
OPTIONAL_FIELDS = ["kind", "tags", "description", "repo", "play", "video", "cheat", "stars"]
# The hub's boolean style flags, in the order they go into tags.
HUB_TAGS = ["vintage", "ambient", "generative"]
WORD = re.compile(r"^[a-z][a-z0-9-]*$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
MAX_DESCRIPTION = 2000
TOP_FIELDS = ["schema", "sequence", "generated", "source", "entries"]
SOURCE_FIELDS = ["url", "home", "attribution", "licence", "licenceUrl", "changes"]
ID = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
SHA = re.compile(r"^[0-9a-f]{64}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
GENERATED = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _https(v):
    return isinstance(v, str) and v.startswith("https://") and not any(c.isspace() for c in v)


def _words(v):
    """True for a list of distinct lower-case words, such as ["groove", "dev"]."""
    return isinstance(v, list) and all(isinstance(w, str) and WORD.match(w) for w in v) and len(set(v)) == len(v)


def _optional_problems(e):
    """Problems with the optional fields of entry e. A missing field is fine."""
    p = []
    if e.get("kind") is not None and not (_words(e["kind"]) and e["kind"]):
        p.append("kind is not null or a non-empty list of distinct lower-case words")
    if e.get("tags") is not None and not _words(e["tags"]):
        p.append("tags is not null or a list of distinct lower-case words")
    for f in ("repo", "play", "video", "cheat"):
        if e.get(f) is not None and not _https(e[f]):
            p.append(f"{f} is not null or an HTTPS URL")
    d = e.get("description")
    if d is not None:
        if not isinstance(d, str) or not d.strip() or len(d) > MAX_DESCRIPTION:
            p.append(f"description is not null or a string of 1 to {MAX_DESCRIPTION} characters")
        # The hub's terms: a maker's card text goes with the maker's name
        # and a link to its repository.
        if e.get("repo") is None:
            p.append("description needs a repo")
    s = e.get("stars")
    if s is not None and (not isinstance(s, int) or isinstance(s, bool) or s < 0):
        p.append("stars is not null or an integer of 0 or more")
    return p


def hub_extras(fw):
    """The optional fields for hub entry fw, and notes about values left out.

    A value of the wrong shape becomes null and a note: these fields are for
    display only, so they never stop a sync."""
    notes = []

    def https(field):
        v = fw.get(field)
        if v is None:
            return None
        if _https(v):
            return v
        notes.append(f"{fw['id']}: {field} {v!r} is not an HTTPS URL")
        return None

    kind = fw.get("kind")
    kind = [kind] if isinstance(kind, str) else kind
    if kind is not None and not (_words(kind) and kind):
        notes.append(f"{fw['id']}: kind {fw.get('kind')!r} is not a word or a list of words")
        kind = None

    repo = fw.get("repo")
    if repo is not None and not (isinstance(repo, str) and REPO.match(repo)):
        notes.append(f"{fw['id']}: repo {repo!r} is not owner/name")
        repo = None
    repo = f"https://github.com/{repo}" if repo else None

    what = fw.get("what")
    what = what.strip() if isinstance(what, str) else None
    if what and len(what) > MAX_DESCRIPTION:
        notes.append(f"{fw['id']}: description longer than {MAX_DESCRIPTION} characters")
        what = None
    if what and repo is None:
        # The hub's terms: show a card text only with a link to the maker's repository.
        notes.append(f"{fw['id']}: description left out, no repo")
        what = None

    stars = fw.get("stars")
    if stars is not None and (not isinstance(stars, int) or isinstance(stars, bool) or stars < 0):
        notes.append(f"{fw['id']}: stars {stars!r} is not a count")
        stars = None

    extras = {
        "kind": kind,
        "tags": [t for t in HUB_TAGS if fw.get(t) is True],
        "description": what or None,
        "repo": repo,
        "play": https("play"),
        "video": https("video"),
        "cheat": https("cheat"),
        "stars": stars,
    }
    return extras, notes


def validate(catalog):
    """A list of problems with the catalog's structure. Empty when it is valid.
    Keep in step with schema/catalog.schema.json."""
    p = []
    if not isinstance(catalog, dict):
        return ["the catalog is not an object"]
    if sorted(catalog) != sorted(TOP_FIELDS):
        p.append(f"top-level fields are {sorted(catalog)}, expected {sorted(TOP_FIELDS)}")
    if catalog.get("schema") != SCHEMA_VERSION:
        p.append(f"schema is {catalog.get('schema')!r}, expected {SCHEMA_VERSION}")
    seq = catalog.get("sequence")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        p.append("sequence is not a positive integer")
    if not isinstance(catalog.get("generated"), str) or not GENERATED.match(catalog["generated"]):
        p.append("generated is not an ISO 8601 UTC time like 2026-12-03T21:03:00Z")
    src = catalog.get("source")
    if not isinstance(src, dict) or sorted(src) != sorted(SOURCE_FIELDS):
        p.append(f"source fields are wrong, expected {sorted(SOURCE_FIELDS)}")
    else:
        if src["attribution"] != HUB_ATTRIBUTION:
            p.append("source.attribution is not the hub's attribution text")
        if src["url"] != HUB_URL or src["home"] != HUB_HOME:
            p.append("source.url or source.home is wrong")
        if src["licence"] != "CC-BY-4.0" or src["licenceUrl"] != "https://creativecommons.org/licenses/by/4.0/":
            p.append("source.licence or source.licenceUrl is wrong")
        if not isinstance(src["changes"], str) or not src["changes"]:
            p.append("source.changes is empty")
    entries = catalog.get("entries")
    if not isinstance(entries, list):
        return p + ["entries is not a list"]
    seen = set()
    for i, e in enumerate(entries):
        where = f"entries[{i}]"
        if not isinstance(e, dict):
            p.append(f"{where} is not an object")
            continue
        where = f"entry {e.get('id')!r}"
        kinds = [k for k in ("download", "link") if k in e]
        if len(kinds) != 1:
            p.append(f"{where} must have exactly one of download or link")
            continue
        if not set(ENTRY_FIELDS + kinds) <= set(e) <= set(ENTRY_FIELDS + kinds + OPTIONAL_FIELDS):
            p.append(f"{where} has fields {sorted(e)}")
            continue
        p += [f"{where}: {x}" for x in _optional_problems(e)]
        if not isinstance(e["id"], str) or not ID.match(e["id"]):
            p.append(f"{where}: bad id")
        elif e["id"] in seen:
            p.append(f"{where}: duplicate id")
        seen.add(e["id"])
        for f in ("name", "maker", "identity"):
            if not isinstance(e[f], str) or not e[f]:
                p.append(f"{where}: {f} is not a non-empty string")
        if e["version"] is not None and (not isinstance(e["version"], str) or not e["version"]):
            p.append(f"{where}: version is not a non-empty string or null")
        if not _https(e["home"]):
            p.append(f"{where}: home is not an HTTPS URL")
        if e["model"] != MODEL:
            p.append(f"{where}: model is not {MODEL}")
        if e["date"] is not None and (not isinstance(e["date"], str) or not DATE.match(e["date"])):
            p.append(f"{where}: date is not YYYY-MM-DD or null")
        if not isinstance(e["beta"], bool):
            p.append(f"{where}: beta is not a boolean")
        if not isinstance(e["base"], list) or not all(isinstance(b, str) for b in e["base"]):
            p.append(f"{where}: base is not a list of strings")
        if isinstance(e["identity"], str) and identity_model(e["identity"]) != MODEL:
            p.append(f"{where}: identity {e['identity']!r} is not an {MODEL} identity")
        if "download" in e:
            d = e["download"]
            if e["layout"] not in ("015", "016"):
                p.append(f"{where}: layout must be 015 or 016 for a download")
            if e["chip"] not in ("new", "old", "any"):
                p.append(f"{where}: chip must be new, old or any for a download")
            if e["licence"] not in DOWNLOAD_LICENCES:
                p.append(f"{where}: licence {e['licence']!r} is not one that allows a download")
            if not isinstance(d, dict) or sorted(d) != ["sha256", "size", "url"]:
                p.append(f"{where}: download must have url, sha256 and size")
                continue
            if not (_https(d["url"]) and (RELEASE_ASSET_URL.match(d["url"]) or PINNED_RAW_URL.match(d["url"]))):
                p.append(f"{where}: download.url is not a GitHub release asset or a pinned raw URL")
            if not isinstance(d["sha256"], str) or not SHA.match(d["sha256"]):
                p.append(f"{where}: download.sha256 is not 64 lower-case hex digits")
            if not isinstance(d["size"], int) or isinstance(d["size"], bool) or not 0 < d["size"] <= MAX_PACKAGE:
                p.append(f"{where}: download.size is out of range")
        else:
            if e["layout"] not in ("015", "016", None):
                p.append(f"{where}: layout must be 015, 016 or null")
            if e["chip"] not in ("new", "old", "any", None):
                p.append(f"{where}: chip must be new, old, any or null")
            if e["licence"] is not None and (not isinstance(e["licence"], str) or not e["licence"]):
                p.append(f"{where}: licence is not a string or null")
            if not _https(e["link"]):
                p.append(f"{where}: link is not an HTTPS URL")
    ids = [e.get("id") for e in entries if isinstance(e, dict)]
    if ids != sorted(ids):
        p.append("entries are not sorted by id")
    return p


def content(catalog):
    """The part of a catalog that sequence counts: all but sequence and generated."""
    return {k: v for k, v in catalog.items() if k not in ("sequence", "generated")}


def dumps(catalog):
    return json.dumps(catalog, indent=2, ensure_ascii=False) + "\n"


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def exclusion_ids(exclusions):
    ids = [x["id"] for x in exclusions["entries"]]
    if len(ids) != len(set(ids)):
        raise CatalogError("exclusions.json has a duplicate id")
    for x in exclusions["entries"]:
        if not x.get("reason"):
            raise CatalogError(f"exclusions.json: {x['id']} has no reason")
    return set(ids)
