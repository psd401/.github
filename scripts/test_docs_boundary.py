# ABOUTME: Offline tests for docs_boundary.py, run on temporary git repos.
# ABOUTME: Run: python3 -I scripts/test_docs_boundary.py (CI: docs-boundary-test.yml).
"""Tests for docs_boundary.py: what is found, what fails a pull request, and
that no output line carries a matched value."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("docs_boundary", HERE / "docs_boundary.py")
db = importlib.util.module_from_spec(spec)
spec.loader.exec_module(db)

ADDR = "10.20.30.40"

# MAC addresses the check must report are joined here at run time, so this
# file holds no address the check itself would report. The temporary repos
# the tests write still get the whole value. None of them is a real device.
MAC = ":".join(("00", "1a", "2b", "3c", "4d", "5e"))
MAC_DOTTED = ".".join(("001a", "2b3c", "4d5e"))
# Locally administered twins of documentation values: outside RFC 7042's
# documentation blocks, so they stay findings.
RANDOM_MAC = ":".join(("02", "00", "5e", "a1", "b2", "c3"))
RANDOM_MAC_DOTTED = ".".join(("0a00", "5ea1", "b2c3"))
LOCAL_BIT_MAC = ":".join(("02", "00", "5E", "00", "53", "01"))
LOCAL_BIT_MAC_DOTTED = ".".join(("0200", "5e00", "53a0"))


def sh(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


class Repo:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        sh(self.path, "init", "-q", "-b", "main")
        sh(self.path, "config", "user.email", "t@example.invalid")
        sh(self.path, "config", "user.name", "t")

    def write(self, rel: str, text: str) -> None:
        f = self.path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)

    def commit(self, author: str | None = None) -> str:
        sh(self.path, "add", "-A")
        who = ["-c", f"user.name={author}"] if author else []
        sh(self.path, *who, "commit", "-q", "-m", "c")
        return sh(self.path, "rev-parse", "HEAD").strip()

    def run(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = db.main([str(self.path), *args])
        return code, out.getvalue()


class Findings(unittest.TestCase):
    def kinds(self, repo: Repo, *domains: str) -> list[tuple[str, int, str]]:
        # These tests check which values are found; lone-mac (the inventory threshold) has its own tests.
        return db.findings(repo.path, list(domains), opts=db.Options(parts=["-lone-mac"]))

    def test_private_addresses_and_macs_outside_restricted(self) -> None:
        r = Repo()
        r.write("README.md", f"core is {ADDR}\n")
        r.write("lab/fixture.py", f'MAC = "{MAC}"\nV6 = "fd12:3456::1"\nDOT = "{MAC_DOTTED}"\n')
        r.write("docs/restricted/hosts.md", f"{ADDR}\n")
        r.write(".openwikiignore", "docs/restricted/\n")
        r.write("ok.md", "doc range 192.0.2.10, public 8.8.8.8, version 10.2.3\n")
        r.commit()
        self.assertEqual(sorted(self.kinds(r)), [
            ("README.md", 1, "restricted"),
            ("lab/fixture.py", 1, "restricted"),
            ("lab/fixture.py", 2, "restricted"),
            ("lab/fixture.py", 3, "restricted"),
        ])

    def test_documentation_macs_are_not_findings(self) -> None:
        r = Repo()
        r.write("tests/ok.py", 'A = "00:00:5E:00:53:01"\nB = "00-00-5e-00-53-ff"\nC = "0000.5e00.53a0"\n'
                               'D = "01:00:5E:90:10:07"\n')
        r.write("tests/randomized.py", f'A = "{RANDOM_MAC}"\nB = "{RANDOM_MAC_DOTTED}"\n')
        r.write("tests/bad.py", f'A = "{LOCAL_BIT_MAC}"\nB = "00:00:5E:00:53:01 {MAC}"\n'
                                f'C = "{LOCAL_BIT_MAC_DOTTED}"\n'
                                f'D = "00:00:5E:00:53:01 {ADDR}"\n')
        r.commit()
        self.assertEqual(sorted(self.kinds(r)), [
            ("tests/bad.py", 1, "restricted"),
            ("tests/bad.py", 2, "restricted"),
            ("tests/bad.py", 3, "restricted"),
            ("tests/bad.py", 4, "restricted"),
            ("tests/randomized.py", 1, "restricted"),
            ("tests/randomized.py", 2, "restricted"),
        ])

    def test_iac_files_and_allow_marker_exempt(self) -> None:
        r = Repo()
        r.write("main.tf", 'cidr_block = "10.0.0.0/16"\n')
        r.write("envs/prod.tfvars", 'subnet = "10.0.1.0/24"\n')
        r.write("tests/test_redact.py", f'assert redact("{ADDR}")  # docs-boundary: allow\nx = "{ADDR}"\n')
        r.commit()
        self.assertEqual(self.kinds(r), [("tests/test_redact.py", 2, "restricted")])

    def test_internal_domain_only_when_named(self) -> None:
        r = Repo()
        r.write("a.md", "ssh core1.net.example.org, mail me@example.org\n")
        r.commit()
        self.assertEqual(self.kinds(r), [])
        self.assertEqual(self.kinds(r, "example.org"), [("a.md", 1, "restricted")])

    def test_wiki_ignore(self) -> None:
        r = Repo()
        r.write("docs/restricted/x.md", "secret-free\n")
        r.commit()
        self.assertEqual(self.kinds(r), [(".openwikiignore", 0, "wiki-ignore")])
        for entry in ("docs/restricted", "/docs/restricted/**", "docs/"):
            r.write(".openwikiignore", entry + "\n")
            self.assertEqual(self.kinds(r), [], entry)

    def test_outside_images_but_not_badges_or_relative(self) -> None:
        r = Repo()
        r.write("README.md", "\n".join([
            "![ci](https://github.com/psd401/x/actions/workflows/ci.yml/badge.svg)",
            "![l](https://img.shields.io/badge/license-MIT-blue)",
            "![shot](./docs/img/shot.png)",
            "![shot](https://i.imgur.com/abc.png)",
            '<img src="https://example.com/a.png" width=10>',
            "[link, not image](https://example.com/a.png)",
        ]) + "\n")
        r.write("notes.txt", "![x](https://example.com/a.png)\n")
        r.commit()
        self.assertEqual(self.kinds(r), [("README.md", 4, "image"), ("README.md", 5, "image")])

    def test_a_version_with_a_build_suffix_is_not_an_address(self) -> None:
        r = Repo()
        r.write("ok.md", "runs 10.9.8.7_65432 today\nimage 10.9.8.7_65432.\n'172.16.5.4_1001', (192.168.3.2_77)\n")
        r.write("bad.md", "10.9.8.7_backup\n10.9.8.7_2026-01-01\n10.9.8.7_20260101.cfg\n10.9.8.7_65432 and 10.9.8.7\n"
                          "10.9.8.7_\n10.9.8.7_65432x\n")
        r.commit()
        self.assertEqual(sorted(self.kinds(r)), [("bad.md", n, "restricted") for n in range(1, 7)])

    def test_parts_name_what_each_line_holds(self) -> None:
        r = Repo()
        r.write("a.md", f"{ADDR}\n{MAC}\nssh core1.net.example.org\n{ADDR} {MAC} core1.net.example.org\nfd12:3456::1\n")
        r.commit()
        parts: dict[tuple[str, int], list[str]] = {}
        found = db.findings(r.path, ["example.org"], parts=parts, opts=db.Options(parts=["-lone-mac"]))
        self.assertEqual(parts, {("a.md", 1): ["address"], ("a.md", 2): ["mac"], ("a.md", 3): ["hostname"],
                                 ("a.md", 4): ["address", "mac", "hostname"], ("a.md", 5): ["address"]})
        self.assertEqual(sorted(parts), sorted((f, n) for f, n, kind in found if kind == "restricted"))

    def test_binary_and_untracked_files_skipped(self) -> None:
        r = Repo()
        r.write("blob.bin", "x\0" + ADDR)
        r.commit()
        r.write("untracked.md", ADDR)
        self.assertEqual(self.kinds(r), [])


class PullRequestMode(unittest.TestCase):
    def test_only_added_lines_fail(self) -> None:
        r = Repo()
        r.write("old.md", f"{ADDR}\n")
        r.write("b.md", "line one\n")
        base = r.commit()
        r.write("b.md", f"line one\n![x](https://example.com/a.png)\n{MAC}\n")
        r.commit()
        code, out = r.run("--base", base, "--parts", "-lone-mac")
        self.assertEqual(code, 1, out)
        self.assertIn("::error file=b.md,line=2::", out)
        self.assertIn("::error file=b.md,line=3::", out)
        self.assertIn("::warning file=old.md,line=1::", out)
        self.assertIn("docs boundary: 2 failing, 1 existing", out)

    def test_existing_findings_do_not_fail(self) -> None:
        r = Repo()
        r.write("old.md", f"{ADDR}\n")
        base = r.commit()
        r.write("new.md", "clean\n")
        r.commit()
        code, out = r.run("--base", base)
        self.assertEqual(code, 0, out)

    def test_wiki_ignore_always_fails_with_base(self) -> None:
        r = Repo()
        r.write("docs/restricted/x.md", "x\n")
        base = r.commit()
        r.write("y.md", "y\n")
        r.commit()
        code, out = r.run("--base", base)
        self.assertEqual(code, 1, out)
        self.assertIn("::error file=.openwikiignore::", out)

    def test_report_mode_never_fails(self) -> None:
        r = Repo()
        r.write("a.md", f"{ADDR}\n")
        r.commit()
        code, out = r.run()
        self.assertEqual(code, 0, out)
        self.assertIn("::warning file=a.md,line=1::", out)

    def test_no_value_is_printed(self) -> None:
        r = Repo()
        r.write("a.md", f"{ADDR} {MAC}\n![x](https://secret.example.com/p.png)\n")
        base = r.commit()
        r.write("a.md", f"{ADDR} {MAC}\n![x](https://secret.example.com/p.png)\n{ADDR}\n")
        r.commit()
        for args in ((), ("--base", base), ("--domain", "example.com")):
            _, out = r.run(*args)
            for value in (ADDR, MAC, "secret.example.com", "10.20"):
                self.assertNotIn(value, out, (args, value))


class ListEntries(unittest.TestCase):
    """Every restricted finding names what it found and the restricted list entry that names its kind."""

    def test_every_part_has_an_entry_and_a_pattern(self) -> None:
        self.assertEqual(sorted(db.ENTRIES), ["address", "hostname", "mac"])
        hosts = [db.re.compile(r"[\w-]+\.example\.org")]
        line = f"{ADDR} {MAC} core1.example.org"
        self.assertEqual(sorted(db.restricted_parts(line, hosts)), sorted(db.ENTRIES))
        for what, entry in db.ENTRIES.values():
            self.assertTrue(what and entry)

    def test_a_finding_cites_its_entry_and_prints_no_value(self) -> None:
        r = Repo()
        r.write("old.md", f"{MAC}\n")
        base = r.commit()
        r.write("new.md", f"{ADDR}\nssh core1.net.example.org\n")
        r.commit()
        code, out = r.run("--base", base, "--domain", "example.org", "--parts", "-lone-mac")
        self.assertEqual(code, 1, out)
        self.assertIn('::error file=new.md,line=1::restricted network detail outside docs/restricted/: '
                      'a private IP address (restricted list entry "IP addresses");', out)
        self.assertIn('::error file=new.md,line=2::restricted network detail outside docs/restricted/: '
                      'a hostname in an internal domain (restricted list entry "hostnames");', out)
        self.assertIn('::warning file=old.md,line=1::restricted network detail outside docs/restricted/: '
                      'a MAC address (restricted list entry "device inventories with MAC addresses");', out)
        for value in (ADDR, MAC, "core1", "example.org"):
            self.assertNotIn(value, out, value)

    def test_a_kind_the_list_does_not_name_is_not_a_finding(self) -> None:
        r = Repo()
        r.write("a.md", "serial CN12AB34CD, VLAN 120, access-list GUEST-IN, object HQ-printers, site HQ,\n"
                        "model 6300M, firmware 10.13.1010\n")
        r.commit()
        self.assertEqual(db.findings(r.path, ["example.org"]), [])


ACCOUNT = "210987654321"
GUID = "1b2c3d4e-5f60-4718-892a-0b1c2d3e4f50"


class CloudIds(unittest.TestCase):
    """--cloud-ids: reported, never failing, no path exempt (not enforced yet)."""

    def test_off_by_default(self) -> None:
        r = Repo()
        r.write("a.md", f"arn:aws:iam::{ACCOUNT}:role/x\n")
        r.commit()
        self.assertEqual(db.findings(r.path, []), [])

    def test_shapes_found_everywhere_and_examples_skipped(self) -> None:
        r = Repo()
        r.write("a.md", f"arn:aws:iam::{ACCOUNT}:role/x\n"
                        f"{ACCOUNT}.dkr.ecr.us-west-2.amazonaws.com/app\n"
                        f"aws_account_id = \"{ACCOUNT}\"\n"
                        "projects/482910573920/locations/us\n"
                        f"tenant_id: {GUID}\n"
                        f"/subscriptions/{GUID}/resourceGroups/rg\n"
                        f"https://login.microsoftonline.com/{GUID}/v2.0\n")
        r.write("main.tf", f'role = "arn:aws:iam::{ACCOUNT}:role/x"  # docs-boundary: allow\n')
        r.write("docs/restricted/ids.md", f"arn:aws:s3::{ACCOUNT}:x\n")
        r.write(".openwikiignore", "docs/restricted/\n")
        r.write("ok.md", "arn:aws:iam::123456789012:role/x\narn:aws:s3:::bucket/key\n"
                         "tenant_id: 00000000-0000-0000-0000-000000000000\n"
                         f"a request id {GUID} and a count of 210987654321 rows\n"
                         "projects/my-project/locations/us\n")
        r.commit()
        self.assertEqual(sorted(db.findings(r.path, [], cloud_ids=True)),
                         [("a.md", n, "cloud-id") for n in range(1, 8)]
                         + [("docs/restricted/ids.md", 1, "cloud-id"), ("main.tf", 1, "cloud-id")])

    def test_never_fails_and_prints_no_value(self) -> None:
        r = Repo()
        r.write("a.md", "x\n")
        base = r.commit()
        r.write("a.md", f"x\narn:aws:iam::{ACCOUNT}:role/x\ntenant_id: {GUID}\n")
        r.commit()
        code, out = r.run("--base", base, "--cloud-ids")
        self.assertEqual(code, 0, out)
        self.assertIn("::warning file=a.md,line=2::", out)
        self.assertIn("cloud-id 2", out)
        for value in (ACCOUNT, GUID):
            self.assertNotIn(value, out)



class NonUtf8Diff(unittest.TestCase):
    def test_a_diff_with_a_non_utf8_line_is_still_checked(self) -> None:
        r = Repo()
        (r.path / "capture.txt").write_bytes(b"serial noise \xcd\xd1\n")
        base = r.commit()
        r.write("capture.txt", f"serial noise\nlink up {ADDR}\n")
        r.commit()
        code, out = r.run("--base", base)
        self.assertEqual(code, 1, out)
        self.assertIn("::error file=capture.txt,line=2::", out)
        self.assertNotIn(ADDR, out)


# A made-up certificate (openssl, key discarded): CN and SAN core1.net.example.org, SAN address 10.20.30.40.
CERT_INTERNAL = (
    "MIICVTCCAfugAwIBAgIJAMvA6kCLio7pMAoGCCqGSM49BAMCMCAxHjAcBgNVBAMM",
    "FWNvcmUxLm5ldC5leGFtcGxlLm9yZzAeFw0yNjEyMTcxNzExMTJaFw0zNjEyMTQx",
    "NzExMTJaMCAxHjAcBgNVBAMMFWNvcmUxLm5ldC5leGFtcGxlLm9yZzCCAUswggED",
    "BgcqhkjOPQIBMIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAAAAAAAAAAAAAA",
    "AP///////////////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP//////////////",
    "/AQgWsY12Ko6k+ez671VdpiGvGUdBrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pm",
    "eOETnSa3gZ9+kARBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC",
    "4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////AAAAAP//////////",
    "vOb6racXnoTzucrC/GMlUQIBAQNCAAQWg1Jmqf63gya/lZl4zJtMDaNkLlWohUA5",
    "57Fqe7PFWgtajZwrOASErWhp2H0uajbqI8bsLN0mg1vx1r6HTO2DoyowKDAmBgNV",
    "HREEHzAdghVjb3JlMS5uZXQuZXhhbXBsZS5vcmeHBAoUHigwCgYIKoZIzj0EAwID",
    "SAAwRQIgGx9L84LY2H48v0pTdkexCF3raimLHPrsakemSQqZVx8CIQCfiK+BKBNv",
    "P89xSEyld05vozYjcy90l2RV+o5UgkXf2Q==",
)


def pem(lines: tuple[str, ...]) -> str:
    return "\n".join(("-----BEGIN CERTIFICATE-----", *lines, "-----END CERTIFICATE-----")) + "\n"


def cert_like(names: tuple[str, ...] = (), addresses: tuple[bytes, ...] = ()) -> str:
    """PEM text holding just the part of a certificate the check reads: a subject alternative name extension."""
    import base64
    general = b"".join(bytes([0x82, len(n)]) + n.encode() for n in names)
    general += b"".join(bytes([0x87, len(a)]) + a for a in addresses)
    seq = bytes([0x30, len(general)]) + general
    der = b"\x06\x03\x55\x1d\x11" + bytes([0x04, len(seq)]) + seq
    text = base64.b64encode(b"\x30\x82\x01\x00" + der).decode()
    return pem(tuple(text[i:i + 64] for i in range(0, len(text), 64)))


class Parts(unittest.TestCase):
    """The parts of the check: each is switched by name, cites its rule, and prints no value."""

    def kinds(self, repo: Repo, *domains: str, facts: dict | None = None, **options) -> list[tuple[str, int, str]]:
        tmp = None
        if facts is not None:
            import json
            tmp = tempfile.TemporaryDirectory()
            for name, value in facts.items():
                (Path(tmp.name) / f"{name}.json").write_text(json.dumps(value))
            options["facts"] = Path(tmp.name)
        return sorted(db.findings(repo.path, list(domains), opts=db.Options(**options)))

    def test_default_parts_and_switching_one_off(self) -> None:
        r = Repo()
        r.write("a.md", f"{ADDR}\n{MAC}\n")
        r.commit()
        self.assertEqual(self.kinds(r), [("a.md", 1, "restricted")])          # one MAC: lone-mac clears it
        self.assertEqual(self.kinds(r, parts=["-lone-mac"]), [("a.md", 1, "restricted"), ("a.md", 2, "restricted")])
        self.assertEqual(self.kinds(r, parts=["-mac"]), [("a.md", 1, "restricted")])
        self.assertEqual(self.kinds(r, parts=["-address", "-lone-mac"]), [("a.md", 2, "restricted")])

    def test_unknown_part_is_refused(self) -> None:
        r = Repo()
        r.write("a.md", "x\n")
        r.commit()
        code, out = r.run("--parts", "no-such-part")
        self.assertEqual(code, 2, out)
        self.assertIn("unknown part", out)

    def test_version_string_is_not_an_address(self) -> None:
        r = Repo()
        r.write("notes.md", "the AP runs AOS 10.4.1.9 today\n"
                            "firmware_version: 10.4.1.9\n"
                            "image (10.4.1.9 build 91234) is on the server\n"
                            f"upgrade the switch at {ADDR} tonight\n"
                            f"version 2 of the plan moves {ADDR}\n")
        r.commit()
        self.assertEqual(self.kinds(r), [("notes.md", 4, "restricted"), ("notes.md", 5, "restricted")])
        self.assertEqual(len(self.kinds(r, parts=["-version"])), 5)

    def test_pattern_mac_is_made_up_on_sight(self) -> None:
        r = Repo()
        r.write("t.py", 'A = "aa:bb:cc:dd:ee:ff"\nB = "00:11:22:33:44:55"\nC = "1111.1111.1111"\n'
                        f'D = "de:ad:be:ef:00:01"\nE = "{MAC}"\n')
        r.commit()
        self.assertEqual(self.kinds(r, parts=["-lone-mac"]), [("t.py", 5, "restricted")])
        self.assertEqual(len(self.kinds(r, parts=["-pattern-mac", "-lone-mac"])), 5)
        # Patterned MACs don't count toward an inventory: one real MAC is left, and lone-mac clears it.
        self.assertEqual(self.kinds(r), [])

    def test_lone_mac_is_not_an_inventory(self) -> None:
        # CIO ruling 2026-12-21 (psd-dev-standards#468, decision 3): a MAC is restricted only in a device inventory.
        macs = [":".join(("00", "1a", "2b", "3c", "4d", f"{i:02x}")) for i in (0x51, 0x62, 0x73)]
        r = Repo()
        r.write("note.md", f"the old NIC was {macs[0]}\n")
        r.write("two.md", f"swap {macs[0]} for {macs[1]}\nthen {macs[1]} again\n")
        r.write("inventory.csv", "".join(f"ap-{i},{m}\n" for i, m in enumerate(macs)))
        r.write("dupes.md", f"{macs[0]}\n{macs[0]}\n{macs[0]}\n")
        r.write("allowed.md", f"{macs[0]}\n{macs[1]}\n{macs[2]} docs-boundary: allow\n")
        r.commit()
        self.assertEqual(self.kinds(r), [("inventory.csv", n, "restricted") for n in (1, 2, 3)])
        self.assertEqual(len(self.kinds(r, parts=["-lone-mac"])), 11)

    def test_lone_mac_leaves_other_kinds_on_the_line(self) -> None:
        r = Repo()
        r.write("a.md", f"{ADDR} {MAC} tcp/8443\n{MAC} tcp/8443\n")
        r.commit()
        parts: dict[tuple[str, int], list[str]] = {}
        db.findings(r.path, [], parts=parts, opts=db.Options())
        self.assertEqual(parts, {("a.md", 1): ["address", "port-path"]})

    def test_public_host_list_clears_a_listed_name(self) -> None:
        r = Repo()
        r.write("a.md", "see www.example.org\nssh core1.net.example.org\n")
        r.commit()
        self.assertEqual(len(self.kinds(r, "example.org")), 2)
        self.assertEqual(self.kinds(r, "example.org", public_hosts=["WWW.example.org"]),
                         [("a.md", 2, "restricted")])

    def test_certificate_that_names_a_private_address_or_internal_host(self) -> None:
        r = Repo()
        r.write("certs/real-shape.pem", pem(CERT_INTERNAL))
        r.write("certs/address.pem", "# pinned\n" + cert_like(addresses=(bytes([10, 20, 30, 40]),)))
        r.write("certs/name.pem", cert_like(names=("core2.net.example.org",)))
        r.write("certs/public.pem", cert_like(names=("www.example.com",), addresses=(bytes([192, 0, 2, 10]),)))
        r.write("docs/restricted/pinned.pem", pem(CERT_INTERNAL))
        r.write(".openwikiignore", "docs/restricted/\n")
        r.commit()
        self.assertEqual(self.kinds(r), [("certs/address.pem", 2, "restricted"),
                                         ("certs/real-shape.pem", 1, "restricted")])
        self.assertEqual(self.kinds(r, "example.org"), [("certs/address.pem", 2, "restricted"),
                                                        ("certs/name.pem", 1, "restricted"),
                                                        ("certs/real-shape.pem", 1, "restricted")])
        self.assertEqual(self.kinds(r, "example.org", parts=["-certificate"]), [])

    def test_locator_form(self) -> None:
        r = Repo()
        good = ["secret://keychain/BOOKSTACK_TOKEN", "secret://actions/DEPLOY_ROLE_ARN",
                "secret://aws-sm/prod/example-app/db#password",
                "secret://bitwarden/Vendor%20Accounts/example-vendor-console#password",
                "the form is `secret://<store>/<item>`, and a tool refuses input with secret:// in it",
                "(see secret://keychain/BOOKSTACK_TOKEN).", "write secret://... where the value would go",
                'B{"a command contains secret://?"}', "is it secret://keychain/BOOKSTACK_TOKEN?",
                'assert refuses("secret://bitwarden/example")',
                # A regular expression for the form is prose about the form, not a locator.
                "the forms: `^secret://(keychain|actions)/[A-Z][A-Z0-9_]*$`",
                "and `^secret://aws-sm/[A-Za-z0-9/_+=.@-]+(#[A-Za-z0-9_.-]+)?$`"]
        bad = ["password: secret://bitwarden/switch-admin", "secret://keychain/bookstack_token",
               "secret://vault/network/core"]
        r.write("docs/runbook.md", "\n".join(good + bad) + "\n")
        r.write("docs/restricted/plan.md", bad[0] + "\n")
        r.write(".openwikiignore", "docs/restricted/\n")
        r.commit()
        self.assertEqual(self.kinds(r), [("docs/restricted/plan.md", 1, "locator")]
                         + [("docs/runbook.md", n, "locator") for n in (13, 14, 15)])
        self.assertEqual(self.kinds(r, parts=["-locator"]), [])

    def test_person_is_a_commit_author_outside_a_dated_attribution(self) -> None:
        r = Repo()
        r.write("seed.md", "x\n")
        r.commit(author="Robin Example")
        r.write("bot.md", "y\n")
        r.commit(author="dependabot[bot]")
        r.write("notes.md", "Robin Example approved the change\n"
                            "ask Robin which uplink to use\n"
                            "Decided (Robin, 2026-11-25): keep both uplinks\n"
                            "a robin sat on the antenna; Robinson Road is the east site\n"
                            "dependabot opened it\n")
        r.commit()
        self.assertEqual(self.kinds(r), [])
        self.assertEqual(self.kinds(r, parts=["person"]), [("notes.md", 1, "person"), ("notes.md", 2, "person")])

    def test_person_hyphen_unrelated_date_and_capitals(self) -> None:
        # CIO ruling 2026-12-21 (psd-dev-standards#468, decision 8): the three gaps read in v1.27.0.
        r = Repo()
        r.write("notes.md", "Jordan-authored runbook\n"
                            "Jordan-Lee is someone else\n"
                            "JORDAN SAMPLE owns the firewall\n"
                            "ask Jordan about the 2026-12-01 upgrade\n"
                            "Decided (Jordan, 2026-12-01): keep both\n"
                            "Jordan's ruling of 2026-12-01 stands\n"
                            "2026-12-01: Jordan Sample approved it\n")
        r.commit()
        self.assertEqual(self.kinds(r, parts=["person"], people=["Jordan Sample"]),
                         [("notes.md", n, "person") for n in (1, 3, 4)])

    def test_person_from_a_list_the_caller_passes(self) -> None:
        r = Repo()
        r.write("notes.md", "Jordan Sample owns the firewall\nask Jordan about it\nper Jordan Sample, 2026-12-01\n"
                            "the river Jordan; Samples are in the lab\n")
        r.write("docs/restricted/deviations.yaml", "approved_by: Jordan\n")
        r.write(".openwikiignore", "docs/restricted/\n")
        r.commit()
        self.assertEqual(self.kinds(r, parts=["person"]), [])
        self.assertEqual(self.kinds(r, parts=["person"], people=["Jordan Sample"]),
                         [("notes.md", 1, "person"), ("notes.md", 2, "person"), ("notes.md", 4, "person")])
        self.assertEqual(self.kinds(r, people=["Jordan Sample"]), [])
        people = r.path.parent / f"{r.path.name}-people.txt"
        people.write_text("# staff\nJordan Sample\n")
        code, out = r.run("--parts", "person", "--people", str(people))
        people.unlink()
        self.assertEqual(code, 0, out)
        self.assertIn("person 3", out)
        self.assertNotIn("Jordan", out)

    def test_textbook_address_in_a_test_of_address_handling(self) -> None:
        r = Repo()
        lines = ('assert is_private("192.168.2.1")\n'          # the same in every network
                 'GATEWAY = "192.168.0.1"\n'
                 'NET = "172.16.0.0/12"\n'
                 'a, b = "10.2.3.4", "10.77.77.77"\n'       # counting or repeated octets: made up on sight
                 'ULA = "fd00::1"\n'
                 f'HOST = "{ADDR}"\n'                        # a specific address: still a finding
                 'PEER = "10.61.7.212"\n'
                 # the private ranges themselves, written as ranges: the same in every network, in any file
                 'RANGES = "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 fd00::/8 fe80::/10"\n'
                 'NOT_AN_ADDRESS = "10.300.1.1"\n'
                 'HOST6 = "fd12:3456:789a::17"\n')          # a specific IPv6 address: still a finding
        r.write("tests/test_net.py", lines)
        r.write("src/net.py", lines)
        # A test file is one in a test folder or named as a test, not any path that holds the letters.
        r.write("src/latest_config.py", 'GATEWAY = "192.168.0.1"\n')
        r.write("contest/protest_notes.md", "gateway 192.168.0.1\n")
        r.write("pkg/net_test.go", 'const gw = "192.168.0.1"\n')
        r.write("web/net.spec.ts", 'const gw = "192.168.0.1";\n')
        r.commit()
        self.assertEqual(self.kinds(r), [("contest/protest_notes.md", 1, "restricted"),
                                         ("src/latest_config.py", 1, "restricted")]
                         + [("src/net.py", n, "restricted") for n in (1, 2, 4, 5, 6, 7, 10)]
                         + [("tests/test_net.py", n, "restricted") for n in (6, 7)])
        self.assertEqual(len(self.kinds(r, parts=["-textbook"])), 20)
        self.assertEqual(len(self.kinds(r, parts=["-textbook", "-test-ipv6"])), 22)

    def test_private_ipv6_in_a_test_file(self) -> None:
        r = Repo()
        lines = 'A = "fd12:3456:789a::17"\nB = "fe80::1ff:fe23:4567:890a"\n'
        r.write("tests/test_v6.py", lines)
        r.write("src/v6.py", lines)
        r.commit()
        src = [("src/v6.py", 1, "restricted"), ("src/v6.py", 2, "restricted")]
        self.assertEqual(self.kinds(r), src)
        self.assertEqual(self.kinds(r, parts=["-test-ipv6"]),
                         src + [("tests/test_v6.py", 1, "restricted"), ("tests/test_v6.py", 2, "restricted")])
        # Once the address plan holds IPv6, an address inside it is a finding in a test too.
        self.assertEqual(self.kinds(r, facts={"subnets": [{"cidr": "fd12:3456:789a::/48"}]}),
                         src + [("tests/test_v6.py", 1, "restricted")])

    def test_version_with_a_build_suffix_is_not_an_address(self) -> None:
        r = Repo()
        r.write("notes.md", "image 10.4.1.9_91234 is staged\n"
                            f"copy {ADDR}_backup.cfg\n")
        r.commit()
        self.assertEqual(self.kinds(r), [("notes.md", 2, "restricted")])

    def test_newline_escapes_are_not_domain_accounts(self) -> None:
        r = Repo()
        r.write("t.py", 'print("EXAMPLE\\nnext\\nlast")\n'
                        'user = "EXAMPLE\\\\nadia"\n')
        r.commit()
        self.assertEqual(self.kinds(r, netbios=["EXAMPLE"]), [("t.py", 2, "restricted")])

    def test_account_names_need_the_domain_or_the_windows_domain(self) -> None:
        r = Repo()
        r.write("README.md", "runs as EXAMPLE\\svc_backup on the server\n"
                             'PRINCIPAL = "svc_backup@EXAMPLE.ORG"\n'
                             "bind as CN=svc_backup,OU=Service,DC=example,DC=org\n"
                             "mail me@example.org or EXAMPLE\\test_user, test@EXAMPLE.ORG\n"
                             'print("EXAMPLE\\nNext line")\n'
                             "OTHER\\svc_backup and svc_backup@OTHER.TEST are someone else's\n")
        r.commit()
        self.assertEqual(self.kinds(r), [])
        self.assertEqual(self.kinds(r, "example.org", netbios=["EXAMPLE"]),
                         [("README.md", n, "restricted") for n in (1, 2, 3)])
        self.assertEqual(self.kinds(r, "example.org", netbios=["EXAMPLE"], parts=["-account"]), [])

    def test_device_shaped_name_at_a_named_site(self) -> None:
        r = Repo()
        r.write("t.py", 'CORE = "NORTH-MDF-1"\nlab = "WEST-MDF-1"\ngroup = "NORTH-APs"\nlower = "east-sw-12"\n'
                        'ap = "NORTH-AP-12"\nap2 = "APNORTH-Gym-1a2b"\n')
        r.commit()
        self.assertEqual(self.kinds(r, sites=["NORTH", "EAST"]), [])
        self.assertEqual(self.kinds(r, sites=["NORTH", "EAST"], parts=["device-shape"]),
                         [("t.py", 1, "restricted"), ("t.py", 4, "restricted")])
        self.assertEqual(self.kinds(r, sites=["NORTH", "EAST"], parts=["endpoint-shape"]),
                         [("t.py", 5, "restricted"), ("t.py", 6, "restricted")])
        self.assertEqual(self.kinds(r, parts=["device-shape", "endpoint-shape"]), [])

    def test_device_name_from_the_facts(self) -> None:
        r = Repo()
        r.write("t.txt", "show run on NORTH-MDF-1\nsaved north-mdf-1-backup.cfg\nNORTH-MDF-2 is made up\n"
                         "roamed to APNORTH-Gym-1a2b\nNORTH-MDF-1  # docs-boundary: allow\n")
        r.commit()
        facts = {"devices": {"NORTH-MDF-1": {"class": "backbone"}, "APNORTH-Gym-1a2b": {"class": "endpoint"}}}
        self.assertEqual(self.kinds(r, facts=facts), [])
        self.assertEqual(self.kinds(r, facts=facts, parts=["device-name"]),
                         [("t.txt", 1, "restricted"), ("t.txt", 2, "restricted")])
        self.assertEqual(self.kinds(r, facts=facts, parts=["endpoint-name"]), [("t.txt", 4, "restricted")])

    def test_vlan_map_is_an_id_tied_to_a_site_or_its_network_name(self) -> None:
        r = Repo()
        r.write("a.md", "vlan 99 is the management network at NORTH\nvlan 99\n    name management\n"
                        "vlan 99 name management\nvlan 98 name management\nNORTH has two closets\n")
        r.commit()
        facts = {"sites": {"NORTH": {"name": "North Elementary"}}, "vlans": {"99": {"name": "management"}}}
        self.assertEqual(self.kinds(r, facts=facts), [])
        self.assertEqual(self.kinds(r, facts=facts, parts=["vlan-map"]),
                         [("a.md", 1, "restricted"), ("a.md", 4, "restricted")])

    def test_rule_content_is_a_district_rule_that_names_an_object(self) -> None:
        r = Repo()
        r.write("t.py", 'RULE = "permit ip any object-group PRINT-SERVERS"\n'
                        'GENERIC = "permit tcp any host 198.51.100.7 eq 443"\n'
                        '{"name": "Step-One", "commands": ["permit tcp any host 198.51.100.7 eq 443"]}\n'
                        'OTHER = "deny ip any object-group LAB-HOSTS"\n'
                        '    set srcaddr "Guest-Wifi"\n')
        r.commit()
        facts = {"acl_rules": ["20 permit ip any object-group PRINT-SERVERS", "10 permit tcp any host 192.0.2.10 eq 443",
                               'set srcaddr "Guest-Wifi"']}
        self.assertEqual(self.kinds(r, facts=facts), [])
        self.assertEqual(self.kinds(r, facts=facts, parts=["rule-content"]),
                         [("t.py", 1, "restricted"), ("t.py", 5, "restricted")])

    def test_address_plan_clears_what_is_outside_it_and_finds_prefixes(self) -> None:
        r = Repo()
        r.write("t.py", f'A = "{ADDR}"\nB = "10.99.1.1"\nV6 = "fd12:3456::1"\n'
                        'if src.startswith("10.20."):\n    nets = ["10.%d.30.0/24" % o for o in octets]\n'
                        'if src.startswith("10.99."):\nprivate = src.startswith("10.") or src.startswith("192.168.")\n')
        r.commit()
        self.assertEqual([n for _, n, _ in self.kinds(r)], [1, 2, 3])
        facts = {"subnets": [{"cidr": "10.20.0.0/16"}, {"cidr": "10.21.30.0/24", "site": "NORTH"}]}
        self.assertEqual([n for _, n, _ in self.kinds(r, facts=facts)], [1, 2, 3])
        self.assertEqual([n for _, n, _ in self.kinds(r, facts=facts, parts=["address-plan"])], [1])
        self.assertEqual([n for _, n, _ in self.kinds(r, facts=facts, parts=["address-plan", "address-prefix"])],
                         [1, 4, 5])

    def test_a_part_without_its_input_is_reported_as_not_run(self) -> None:
        r = Repo()
        r.write("a.md", "NORTH-MDF-1\n")
        base = r.commit()
        code, out = r.run("--base", base, "--parts", "device-name vlan-map person")
        self.assertEqual(code, 0, out)
        self.assertIn("not run: device-name, vlan-map (no facts)", out)
        self.assertNotIn("not run: person", out)

    def test_warn_only_part_never_fails_a_pull_request(self) -> None:
        r = Repo()
        r.write("a.md", "x\n")
        base = r.commit()
        r.write("a.md", "x\nsecret://vault/network/core\n")
        r.commit()
        code, out = r.run("--base", base)
        self.assertEqual(code, 1, out)
        self.assertIn("::error file=a.md,line=2::", out)
        code, out = r.run("--base", base, "--parts", "?locator")
        self.assertEqual(code, 0, out)
        self.assertIn("::warning file=a.md,line=2::", out)
        self.assertIn("warn-only", out)

    def test_each_finding_names_what_it_found_and_never_the_value(self) -> None:
        r = Repo()
        r.write("a.md", "x\n")
        r.write("scratch/a.py", "x\n")
        base = r.commit()
        r.write("a.md", "x\nhttps://core1.net.example.org:8443/admin\nruns as EXAMPLE\\svc_backup\n"
                        "NORTH-MDF-1 uplink\nsecret://vault/network/core\n")
        r.write("scratch/a.py", f'x\nHOST = "{ADDR}"\n')
        r.commit()
        code, out = r.run("--base", base, "--domain", "example.org", "--netbios", "EXAMPLE", "--site", "NORTH",
                          "--parts", "device-shape")
        self.assertEqual(code, 1, out)
        lines = {ln.split("::")[1]: ln for ln in out.splitlines() if ln.startswith("::error")}
        self.assertIn('restricted list entry "hostnames"', lines["error file=a.md,line=2"])
        self.assertIn('restricted list entry "ports and paths"', lines["error file=a.md,line=2"])
        self.assertIn('restricted list entry "account, service and share names"', lines["error file=a.md,line=3"])
        self.assertIn("device", lines["error file=a.md,line=4"])
        self.assertIn("04 rule 26", lines["error file=a.md,line=5"])
        self.assertIn("22 rule 16", lines["error file=scratch/a.py,line=2"])
        for value in ("core1", "8443", "svc_backup", "NORTH-MDF", "vault/network", ADDR):
            self.assertNotIn(value, out, value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
