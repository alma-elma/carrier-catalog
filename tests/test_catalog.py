# SPDX-License-Identifier: MIT
"""Tests for scripts/catalog_lib.py and scripts/sync. No network.

Run: python3 -m unittest discover -s tests
"""

import copy
import importlib.machinery
import importlib.util
import json
import os
import random
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import catalog_lib as L  # noqa: E402


def load_script(name):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(ROOT, "scripts", name))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


sync = load_script("sync")
verify = load_script("verify")


def table_entry(name, address, length, attribute, data_crc=0):
    raw = bytearray(32)
    raw[2:4] = data_crc.to_bytes(2, "little")
    raw[4:8] = address.to_bytes(4, "little")
    raw[8:12] = length.to_bytes(4, "little")
    raw[12] = attribute
    raw[16:16 + len(name)] = name.encode()
    raw[0:2] = L.crc16(raw[2:32]).to_bytes(2, "little")
    return bytes(raw)


def make_package(identity, regions, key=L.CHIP_KEY, break_app=False):
    """A synthetic .fwsc package: the inverse of parse_package."""
    app = bytes(random.Random(1).randrange(256) for _ in range(0x100))
    plain = bytearray(b"\xff" * 0x2000)
    rows = [table_entry("app.bin", 0x200, len(app), 0x82, L.crc16(app))]
    rows += [table_entry(n, a, 0x1000, 0x12) for n, a in regions.items()]
    for i, r in enumerate(rows):
        plain[32 * i:32 * (i + 1)] = r
    plain[0x200:0x200 + len(app)] = app
    if break_app:
        plain[0x200] ^= 0xFF
    area = bytearray()
    for a in range(0, len(plain), 32):
        area += L.enc(plain[a:a + 32], key ^ ((a >> 2) & 0xFFFF))
    flash = b"\xff" * 0x4000 + bytes(area)

    entry = bytearray(0x50)
    entry[4:6] = L.crc16(flash).to_bytes(2, "little")
    entry[8:12] = (0x90).to_bytes(4, "little")
    entry[12:16] = len(flash).to_bytes(4, "little")
    entry[0x40:0x49] = b"flash.bin"
    stored = L.enc(bytes(entry), 0xFFFF)
    head = bytearray(0x40)
    head[2:4] = L.crc16(stored).to_bytes(2, "little")
    head[8:10] = (1).to_bytes(2, "little")
    head[0:2] = L.crc16(head[2:]).to_bytes(2, "little")
    image = L.enc(bytes(head), 0xFFFF) + stored + flash

    assert len(identity) < 20
    raw = bytearray()
    for i in range(20):
        marker = (ord(identity[i]) + i + 1) & 0xFF if i < len(identity) else 0x7D
        raw += image[i * 47:(i + 1) * 47] + bytes([marker])
    raw += image[20 * 47:]
    return bytes(raw)


LAYOUT_015 = {"VM": 0x93000, "BTIF": 0xE9000, "USR": 0xEA000}
LAYOUT_016 = {"VM": 0xBA000, "SEQ64": 0xDA000, "BTIF": 0xEC000}
FM1_OPEN = {"VM": 0x73000, "BTIF": 0x7B000}


class CipherTests(unittest.TestCase):
    def test_crc16_matches_xmodem(self):
        # CRC-16/XMODEM check value.
        self.assertEqual(L.crc16(b"123456789"), 0x31C3)
        data = bytes(range(256)) * 3
        self.assertEqual(L.crc16(data), L._crc16_bitwise(data))

    def test_enc_is_its_own_inverse(self):
        data = bytes(range(100))
        self.assertEqual(L.enc(L.enc(data, 0x980F), 0x980F), data)

    def test_line_keystream_matches_enc(self):
        rng = random.Random(7)
        for _ in range(200):
            key = rng.randrange(0x10000)
            self.assertEqual(L._line_keystream(key).to_bytes(32, "big"), L.enc(bytes(32), key))


class PackageTests(unittest.TestCase):
    def test_015_package(self):
        self.assertEqual(L.check_package(make_package("FM-1_900", LAYOUT_015)), ("FM-1_900", "015", []))

    def test_016_package(self):
        self.assertEqual(L.check_package(make_package("FM-1_016", LAYOUT_016)), ("FM-1_016", "016", []))

    def test_fm1_open_layout_is_unknown(self):
        self.assertEqual(L.check_package(make_package("FM-1_8133700", FM1_OPEN)), ("FM-1_8133700", None, []))

    def test_moved_vm_passes_carriers_015_test_but_is_odd(self):
        # bubba: VM at 0xE1000. loom and yehnah: 0x97000.
        for vm in (0xE1000, 0x97000, 0xA6000, 0xCE000):
            moved = dict(LAYOUT_015, VM=vm)
            self.assertEqual(L.check_package(make_package("FM-1_003", moved)),
                             ("FM-1_003", "015", [f"VM at 0x{vm:X}, not 0x93000"]))

    def test_015_without_btif_is_odd(self):
        regions = {"VM": 0x93000, "USR": 0xEA000}
        self.assertEqual(L.check_package(make_package("FM-1_900", regions))[1:], ("015", ["no BTIF region"]))

    def test_moved_btif_is_odd(self):
        regions = dict(LAYOUT_015, BTIF=0xE8000)
        self.assertEqual(L.check_package(make_package("FM-1_900", regions))[1:],
                         ("015", ["BTIF at 0xE8000, not 0xE9000"]))

    def test_other_regions_are_not_checked(self):
        # pigeon has two more regions and passes.
        regions = dict(LAYOUT_015, KOPOOL2=0x78000, KOPOOL3=0x5F000)
        self.assertEqual(L.check_package(make_package("FM-1_900", regions))[1:], ("015", []))

    def test_wrong_chip_key_fails(self):
        with self.assertRaises(L.CatalogError):
            L.check_package(make_package("FM-1_900", LAYOUT_015, key=0x1234))

    def test_damaged_app_fails(self):
        with self.assertRaises(L.CatalogError):
            L.check_package(make_package("FM-1_900", LAYOUT_015, break_app=True))

    def test_damaged_package_fails(self):
        raw = bytearray(make_package("FM-1_900", LAYOUT_015))
        raw[-5] ^= 1
        with self.assertRaises(L.CatalogError):
            L.check_package(bytes(raw))

    def test_not_a_package(self):
        with self.assertRaises(L.CatalogError):
            L.check_package(b"\0" * 10)


def good_catalog():
    return {
        "schema": 1,
        "sequence": 3,
        "generated": "2026-12-03T21:03:00Z",
        "source": sync.source_block(),
        "entries": [
            {
                "id": "a", "name": "A", "maker": "M", "home": "https://github.com/m/a",
                "model": "FM-1", "version": "1.0", "date": "2026-11-01", "beta": False,
                "identity": "FM-1_900", "layout": "015", "chip": "new", "base": ["felucca"],
                "licence": "GPL-3.0",
                "download": {"url": "https://github.com/m/a/releases/download/v1.0/a-1.0.fwsc",
                             "sha256": "0" * 64, "size": 610000},
            },
            {
                "id": "b", "name": "B", "maker": "M", "home": "https://github.com/m/b",
                "model": "FM-1", "version": "2", "date": None, "beta": True,
                "identity": "FM-1_901", "layout": None, "chip": None, "base": [],
                "licence": None, "link": "https://m.github.io/b/",
            },
        ],
    }


class ValidateTests(unittest.TestCase):
    def test_good(self):
        self.assertEqual(L.validate(good_catalog()), [])

    def bad(self, change):
        c = good_catalog()
        change(c)
        self.assertNotEqual(L.validate(c), [], "expected a problem")

    def test_both_download_and_link(self):
        self.bad(lambda c: c["entries"][0].update(link="https://x"))

    def test_http_url(self):
        self.bad(lambda c: c["entries"][0]["download"].update(url="http://github.com/m/a/releases/download/v1/a.fwsc"))

    def test_other_host(self):
        self.bad(lambda c: c["entries"][0]["download"].update(url="https://example.com/a.fwsc"))

    def test_raw_url_must_pin_a_commit(self):
        self.bad(lambda c: c["entries"][0]["download"].update(
            url="https://raw.githubusercontent.com/m/a/main/a.fwsc"))

    def test_upper_case_sha(self):
        self.bad(lambda c: c["entries"][0]["download"].update(sha256="A" * 64))

    def test_download_needs_layout(self):
        self.bad(lambda c: c["entries"][0].update(layout=None))

    def test_download_needs_known_licence(self):
        self.bad(lambda c: c["entries"][0].update(licence="Proprietary"))

    def test_extra_field(self):
        self.bad(lambda c: c["entries"][1].update(extra=1))

    def test_duplicate_id(self):
        self.bad(lambda c: c["entries"].append(copy.deepcopy(c["entries"][1])))

    def test_unsorted(self):
        self.bad(lambda c: c["entries"].reverse())

    def test_attribution(self):
        self.bad(lambda c: c["source"].update(attribution="The Firmware Hub"))

    def test_other_model(self):
        self.bad(lambda c: c["entries"][1].update(identity="SMK-37 Pro_900"))

    def test_empty_version(self):
        self.bad(lambda c: c["entries"][0].update(version=""))

    def test_null_version_is_valid(self):
        c = good_catalog()
        c["entries"][0]["version"] = None
        self.assertEqual(L.validate(c), [])

    def test_sequence_bool(self):
        self.bad(lambda c: c.update(sequence=True))


class SchemaFileTests(unittest.TestCase):
    """schema/catalog.schema.json must name the same fields as validate()."""

    def test_fields_match(self):
        with open(os.path.join(ROOT, "schema", "catalog.schema.json"), encoding="utf-8") as f:
            s = json.load(f)
        self.assertEqual(sorted(s["required"]), sorted(L.TOP_FIELDS))
        self.assertEqual(sorted(s["properties"]["source"]["required"]), sorted(L.SOURCE_FIELDS))
        common = s["$defs"]["common"]
        self.assertEqual(sorted(common["required"]), sorted(L.ENTRY_FIELDS))
        self.assertEqual(sorted(s["$defs"]["download"]["properties"]["licence"]["enum"]),
                         sorted(L.DOWNLOAD_LICENCES))
        self.assertEqual(s["properties"]["source"]["properties"]["attribution"]["const"], L.HUB_ATTRIBUTION)


def hub_entry(**kw):
    e = {"id": "x", "devices": ["m-vave-fm-1"], "release": "https://github.com/o/r/releases/tag/v1",
         "tag": "v1", "lic": "GPL-3.0"}
    e.update(kw)
    return e


class ClassifyTests(unittest.TestCase):
    def test_download(self):
        self.assertEqual(sync.classify(hub_entry(), set())[0], "download")

    def test_excluded(self):
        self.assertEqual(sync.classify(hub_entry(), {"x"})[0], "excluded")

    def test_hub_link_only(self):
        self.assertEqual(sync.classify(hub_entry(linkOnly=True), set())[0], "link")

    def test_not_github(self):
        self.assertEqual(sync.classify(hub_entry(release="https://x.github.io/r/", tag=None), set())[0], "link")

    def test_no_licence(self):
        self.assertEqual(sync.classify(hub_entry(lic=None), set())[0], "link")

    def test_other_licence(self):
        self.assertEqual(sync.classify(hub_entry(lic="GPL-3.0 + SDK exception"), set())[0], "link")

    def test_other_device(self):
        self.assertEqual(sync.classify(hub_entry(devices=["m-vave-smk-37-pro"]), set())[0], "skip")

    def test_beta_is_left_out(self):
        self.assertEqual(sync.classify(hub_entry(beta=True), set())[0], "beta")

    def test_beta_link_is_left_out(self):
        self.assertEqual(sync.classify(hub_entry(beta=True, linkOnly=True), set())[0], "beta")
        self.assertEqual(sync.classify(hub_entry(beta=True, lic=None), set())[0], "beta")
        self.assertEqual(sync.classify(hub_entry(beta=True, release="https://x.github.io/r/", tag=None), set())[0],
                         "beta")

    def test_not_beta(self):
        self.assertEqual(sync.classify(hub_entry(beta=False), set())[0], "download")

    def test_exclusion_comes_before_beta(self):
        self.assertEqual(sync.classify(hub_entry(beta=True), {"x"})[0], "excluded")


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)


class SyncTests(unittest.TestCase):
    """scripts/sync from a saved hub list, with the downloads faked."""

    def full_hub_entry(self, fid, identity, beta, package):
        return {
            "id": fid, "name": fid.title(), "author": "M", "source": f"https://github.com/m/{fid}",
            "version": "1.0", "date": "2026-11-01", "beta": beta, "product": identity, "chip": "new",
            "base": [], "lic": "GPL-3.0", "devices": ["m-vave-fm-1"],
            "release": f"https://github.com/m/{fid}/releases/tag/v1", "tag": "v1",
            "sha256": L.sha256(package), "size": len(package),
        }

    def run_sync(self, hub_entries, packages):
        tmp = tempfile.mkdtemp()
        paths = {n: os.path.join(tmp, n + ".json") for n in ("hub", "exclusions", "pinned")}
        write_json(paths["hub"], {"license": {"license": "CC-BY-4.0"}, "updated": "test",
                                  "firmwares": hub_entries})
        write_json(paths["exclusions"], {"entries": []})
        write_json(paths["pinned"], {"entries": []})
        catalog = os.path.join(tmp, "catalog.json")

        def resolve(fw, token):
            return f"https://github.com/m/{fw['id']}/releases/download/v1/{fw['id']}.fwsc", None

        def get(url, **kw):
            return packages[url.rsplit("/", 1)[1][:-5]]

        with mock.patch.object(sync, "resolve_asset", resolve), mock.patch.object(L, "http_get", get), \
                mock.patch("sys.stdout"):
            rc = sync.main(["--hub-file", paths["hub"], "--catalog", catalog, "--exclusions", paths["exclusions"],
                            "--pinned", paths["pinned"], "--jobs", "1"])
        self.assertEqual(rc, 0)
        return L.load_json(catalog)

    def test_rules(self):
        packages = {
            "normal": make_package("FM-1_900", LAYOUT_015),
            "oddvm": make_package("FM-1_901", dict(LAYOUT_015, VM=0x97000)),
            "betanormal": make_package("FM-1_902", LAYOUT_015),
        }
        hub = [
            self.full_hub_entry("normal", "FM-1_900", False, packages["normal"]),
            self.full_hub_entry("oddvm", "FM-1_901", False, packages["oddvm"]),
            self.full_hub_entry("betanormal", "FM-1_902", True, packages["betanormal"]),
            dict(self.full_hub_entry("betalink", "FM-1_903", True, b"x"), linkOnly=True),
        ]
        catalog = self.run_sync(hub, packages)
        self.assertEqual([e["id"] for e in catalog["entries"]], ["normal"])
        kept = catalog["entries"][0]
        self.assertEqual((kept["layout"], kept["beta"]), ("015", False))
        self.assertIn("download", kept)
        self.assertEqual(L.validate(catalog), [])


class VerifyTests(unittest.TestCase):
    def test_beta_entry_is_a_problem(self):
        tmp = tempfile.mkdtemp()
        catalog = os.path.join(tmp, "catalog.json")
        exclusions = os.path.join(tmp, "exclusions.json")
        pinned = os.path.join(tmp, "pinned.json")
        c = good_catalog()
        write_json(exclusions, {"entries": []})
        write_json(pinned, {"entries": []})
        args = ["--catalog", catalog, "--exclusions", exclusions, "--pinned", pinned, "--offline"]
        with mock.patch("sys.stdout"), mock.patch("sys.stderr"):
            c["entries"][1]["beta"] = True
            write_json(catalog, c)
            self.assertEqual(verify.main(args), 1)
            c["entries"][1]["beta"] = False
            write_json(catalog, c)
            self.assertEqual(verify.main(args), 0)


class RepoFilesTests(unittest.TestCase):
    def test_exclusions_have_reasons(self):
        ids = L.exclusion_ids(L.load_json(os.path.join(ROOT, "exclusions.json")))
        self.assertEqual(ids, {"clatter", "dx747", "fm1sf2", "visceratape", "arpattack", "fm2000"})

    def test_catalog_has_no_betas(self):
        c = L.load_json(os.path.join(ROOT, "catalog.json"))
        self.assertEqual(L.validate(c), [])
        self.assertEqual([e["id"] for e in c["entries"] if e["beta"]], [])

    def test_pinned_entries_are_not_betas(self):
        for p in L.load_json(os.path.join(ROOT, "pinned.json"))["entries"]:
            self.assertIs(p["beta"], False, p["id"])

    def test_pinned_entries_are_valid(self):
        c = good_catalog()
        pinned = [{k: v for k, v in p.items() if k != "why"}
                  for p in L.load_json(os.path.join(ROOT, "pinned.json"))["entries"]]
        c["entries"] = sorted(pinned, key=lambda e: e["id"])
        self.assertEqual(L.validate(c), [])


if __name__ == "__main__":
    unittest.main()
