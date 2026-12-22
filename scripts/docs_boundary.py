# ABOUTME: The security-scan docs check: restricted network detail stays in docs/restricted/, and Markdown images live in the repo.
# ABOUTME: psd-dev-standards standards/22 rule 3 and rule 16 / Part E (CIO decision 2026-11-25). Stdlib only; never prints a matched value.
"""Docs boundary check.

Usage: python3 -I docs_boundary.py REPO [--base SHA] [--domain DOMAIN]... [--cloud-ids]
           [--parts "NAME -NAME ?NAME"] [--netbios NAME]... [--site CODE]...
           [--public-hosts FILE] [--people FILE] [--facts DIR]

Reads every file git tracks in REPO and reports:

  restricted  a private IPv4 address (RFC 1918), a private or link-local
              IPv6 address, a MAC address, a hostname in a --domain, or one of
              the other kinds a part below finds, in any
              text file outside docs/restricted/ (standards/22 Part E: restricted
              detail lives in docs/restricted/ and nowhere else; tests and
              fixtures use made-up values such as RFC 5737 192.0.2.0/24).
              Each finding says which of these it found and names the entry
              of Part E's restricted list it falls under (ENTRIES and PARTS
              below); a kind of value the list does not name is not a finding.
              A dotted number followed by an underscore and a build number
              (a firmware version such as 10.9.8.7_65432) is not an address.
              The RFC 7042 documentation MACs (00:00:5E:00:53:xx and
              01:00:5E:90:10:xx) are the made-up MACs to use and are not
              findings. A MAC is restricted only as part of a device inventory
              (CIO ruling 2026-12-21, psd-dev-standards#468): a file with fewer
              than 3 distinct real MACs has none reported (the lone-mac part).
              In an inventory every MAC is, a randomized one included
  locator     a secret:// locator that names an item and matches none of the three
              forms of standards/04 rule 26. Read in every file, docs/restricted/
              included; the allow marker does not apply
  person      only with the person part: the name of a person who commits to this
              repo or is on the --people list, full or first name alone, as written
              or in capitals, outside a dated attribution: the date must sit right
              beside the name, as in "(Name, 2026-12-01)" or "Name, 2026-12-01"
              (standards/04 rule 19 and its dated-attribution exception; CIO
              ruling 2026-12-21, psd-dev-standards#468). A name joined to a word
              by a hyphen ("Name-authored") counts; a hyphenated surname does not
              match a name on its own. Licence and notice files and docs/restricted/ are not read
  wiki-ignore docs/restricted/ exists but .openwikiignore doesn't list it
  image       a Markdown image whose source is an outside URL (standards/22
              rule 3: an image lives with the document that uses it). Status
              badges (img.shields.io, badgen.net, .../badge.svg) are exempt.
  cloud-id    only with --cloud-ids, for a public repo: an AWS account number,
              a Google Cloud project number, or an Azure or Entra tenant or
              subscription id, recognised by its shape (an ARN, a registry or
              sign-in host, a resource path, or a named setting). No path is
              exempt, Terraform and docs/restricted/ included, and the allow
              marker does not apply (standards/22 Part E: a public repo
              carries none). The vendors' documentation examples are skipped.
              NOT ENFORCED YET: a cloud-id finding is always a warning and
              never fails a run; no workflow passes --cloud-ids.

With --base, only findings on lines added since BASE fail (exit 1): a pull
request can't add restricted detail or an outside image, and a repo isn't
failed for what it held before this check existed. Findings elsewhere are
printed as warnings with a count. The wiki-ignore finding always fails, since
the fix is one line. Without --base every finding is a warning (exit 0).

Not checked for restricted detail: Terraform and HCL files (*.tf, *.tf.json,
*.tfvars, *.hcl), which standards/22 rule 20 says hold a system's intended
configuration, CIDR blocks included; and any line carrying the marker
`docs-boundary: allow` (for a test of a redactor that must see a private
range). The marker is visible in review, so every use is a reviewed choice.

The check is made of parts (PARTS below). Each part finds one kind of value and cites
the rule, or the entry of standards/22 Part E's restricted list, that names that kind.
--parts switches each on its own: NAME on, -NAME off, ?NAME on as warn-only (reported,
never failing).

  On unless switched off:
    address, mac, hostname   the three kinds above
    version       clears a software or firmware version named as one ("AOS 10.4.1.9",
                  "10.4.1.9 build 91234"); a build suffix ("10.4.1.9_91234") is never
                  read as an address, whatever this part is set to
    textbook      clears, in a test file, a private address that is the same in every
                  network or made up on sight (192.168.0.1, 10.2.3.4, 10.77.77.77, fd00::1),
                  and in any file the private ranges written as ranges (10.0.0.0/8)
    test-ipv6     clears any private IPv6 address in a test file, unless subnets.json holds
                  an IPv6 prefix that contains it
    pattern-mac   clears a MAC whose bytes repeat or count (aa:bb:cc:dd:ee:ff)
    lone-mac      clears every MAC in a file with fewer than 3 distinct real MACs: one MAC is
                  not a device inventory (CIO ruling 2026-12-21, psd-dev-standards#468)
    certificate   a certificate that names a private address or a --domain host
    account       a domain account, Kerberos principal or directory name (--domain, --netbios)
    locator       the locator kind above
    port-path, live-state   add to another part's finding that the line also holds a port
                  or path, or sits in a scratch, session or capture folder (22 rule 16)
  Off unless switched on (each waits for a ruling or an input):
    person        the person kind above (--people, and the repo's own commit authors)
    device-shape, endpoint-shape   a switch-shaped or AP-shaped name at a --site
    vlan-map      a VLAN id tied to a --site code or to its network name (vlans.json)
    device-name, endpoint-name     a name from devices.json, alone or with a suffix
    rule-content  a rule from acl_rules.json that names an object
    address-plan  clears a private address outside subnets.json
    address-prefix   a prefix ("10.20.") or template ("10.%d.30.0/24") of subnets.json

A part that needs something the check cannot hold says where it comes from. The check
never holds a district value itself:

  --domain        internal DNS domains
  --netbios       Windows domain names, as in NAME\\account
  --site          site codes
  --public-hosts  the district's public host names, one per line or a public_hosts.json:
                  a listed name has a public DNS record and is not a finding
  --people        full names, one per line
  --facts         a folder of JSON files in this check's own input format. A file that is
                  absent leaves the parts that need it not run:
                    sites.json      site codes, as a list or as the keys of an object
                    vlans.json      {"<vlan id>": {"name": "<network name>"}}
                    subnets.json    [{"cidr": "<prefix>"}], the address plan
                    devices.json    {"<device name>": {"class": "backbone" or "endpoint"}}
                    acl_rules.json  ["<rule line>"]
                  This is how a caller hands facts to the check. It says nothing about
                  where the district keeps them: that is not decided here.

A part that is on but has no input is listed on the last line as not run; it never counts
as passed.

A finding names the file, line and kind, never the value.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

RESTRICTED_DIR = "docs/restricted/"
WIKI_IGNORE = ".openwikiignore"
MARKDOWN = (".md", ".markdown", ".mdx")
MAX_BYTES = 1_000_000
MAX_WARNINGS = 20
IAC = (".tf", ".tf.json", ".tfvars", ".hcl")
ALLOW = "docs-boundary: allow"
# .openwikiignore lines that cover docs/restricted/ (the folder itself or all of docs/).
IGNORE_ENTRIES = {f"{d}{s}" for d in ("docs/restricted", "docs") for s in ("", "/", "/*", "/**")}

# The same patterns as psd401/netchange's boundary check (netchange_profile.py).
# The last lookahead leaves out a firmware version with a build suffix (10.9.8.7_65432): the build number
# ends the token. An address glued to anything else (10.9.8.7_backup, 10.9.8.7_20260101.cfg) is still matched.
PRIVATE_V4 = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}(?![\d.]*\d)"
    r"(?!_\d+(?![\w-]|\.\w))")
PRIVATE_V6 = re.compile(
    r"(?<![0-9A-Fa-f:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]*:)+[0-9a-f]*(?![0-9A-Fa-f:])",
    re.IGNORECASE)
MAC_DOTTED = re.compile(r"(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])")
MAC = re.compile(r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])")
# RFC 7042 section 2.1.2: MAC addresses reserved for documentation, unicast and multicast.
# They identify no device, so they are the made-up values a test or fixture should use.
DOC_MAC_PREFIXES = ("00005e0053", "01005e9010")

# What the restricted finding can hold: what the check calls it, and the entry of the restricted list in
# psd-dev-standards standards/22 Part E ("PSD restricted list (rule 9)") that names its kind. The list is
# closed: a pattern is added to this check only together with the entry that names what it finds, and a
# value whose kind no entry names (a serial number, a bare VLAN id, the name of an ACL or object, a site
# code, a model, a firmware version) is not a finding.
# These three are the patterns every caller runs. The parts added since cite their entry in PARTS.
ENTRIES = {
    "address": ("a private IP address", "IP addresses"),
    "mac": ("a MAC address", "device inventories with MAC addresses"),
    "hostname": ("a hostname in an internal domain", "hostnames"),
}

# The parts of the check. name -> (finding kind, what the finding says, the rule or restricted list entry it
# cites). "restricted" parts find a kind of value that standards/22 Part E's restricted list names; the other
# kinds come from their own rule. A part is added only together with the rule that names what it finds.
_E = 'restricted list entry "%s"'
PARTS = {
    **{name: ("restricted", what, _E % entry) for name, (what, entry) in ENTRIES.items()},
    "certificate": ("restricted", "a certificate that names a private address or an internal host",
                    _E % "hostnames" + " or " + _E % "IP addresses"),
    "account": ("restricted", "a domain account, principal or directory name",
                _E % "account, service and share names"),
    "address-prefix": ("restricted", "a prefix or template of the district's address plan", _E % "IP addresses"),
    "device-name": ("restricted", "the name of a district network device", _E % "hostnames"),
    "endpoint-name": ("restricted", "the name of a district access point or other endpoint", _E % "hostnames"),
    "device-shape": ("restricted", "a device-shaped name at a district site",
                     _E % "hostnames" + "; a made-up name uses a made-up site, standards/04 rule 19 (j)"),
    "endpoint-shape": ("restricted", "an access-point-shaped name at a district site",
                       _E % "hostnames" + "; a made-up name uses a made-up site, standards/04 rule 19 (j)"),
    "vlan-map": ("restricted", "a VLAN id tied to its site or its network name", _E % "VLAN maps"),
    "rule-content": ("restricted", "a rule copied from a district ACL or policy",
                     _E % "firewall policy, ACL and filtering detail"),
    # Riders: they add to a finding another part made, never make one.
    "port-path": ("restricted", "a port or path of that system", _E % "ports and paths"),
    "live-state": ("restricted", "in a scratch, session or capture folder",
                   "standards/22 rule 16: live state and working files are not kept in a repo"),
    # Clearing parts: they take a finding away.
    "version": ("clears", "a software or firmware version is not an address", ""),
    "pattern-mac": ("clears", "a MAC address with an obvious made-up pattern is not a finding", ""),
    "lone-mac": ("clears", "a MAC address outside a device inventory (3 or more in a file) is not a finding", ""),
    "address-plan": ("clears", "a private address outside the district's address plan is not a finding", ""),
    "textbook": ("clears", "a textbook or patterned private address in a test file is not a finding", ""),
    "test-ipv6": ("clears", "a private IPv6 address in a test file is not a finding, unless the plan holds it", ""),
    # Other rules.
    "locator": ("locator", "", ""),
    "person": ("person", "", ""),
}
# On unless switched off. The rest wait for a ruling or an input (see --parts and the PR that added them).
DEFAULT_PARTS = ("address", "mac", "hostname", "certificate", "account", "port-path", "live-state", "version",
                 "textbook", "test-ipv6", "pattern-mac", "lone-mac", "locator")
RIDERS = ("port-path", "live-state")
# Which fact each part needs; a part that is on without it is reported as not run.
NEEDS_FACT = {"address-plan": "subnets", "address-prefix": "subnets", "device-name": "devices",
              "endpoint-name": "devices", "rule-content": "acl_rules"}
NEEDS_SITES = ("device-shape", "endpoint-shape")
NEEDS_DOMAIN = ("hostname",)

VERSION_BEFORE = re.compile(r"(?i)(?:\baos(?:-?cx)?|arubaos|fortios|\bversion|firmware|\bbuild|\brelease)\w*\W{0,3}v?$")
VERSION_AFTER = re.compile(r"(?i)\W{0,2}(?:build\b|-?beta|-rc)")
# Where a test lives. standards/22 Part E: a generic private range or textbook address used in a test of address
# handling is not restricted, because it is the same in every network and says nothing about this one.
# A test file sits in a test folder or is named as one (test_x.py, x_test.go, x.test.ts, x.spec.ts); a path that
# merely holds the letters (latest_config.py) is not one.
TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|testing|fixtures?|spec|__tests__|testdata)/"
                       r"|(?:^|/)test_[^/]*$|(?:^|/)[^/]*_test\.[^/]+$|(?:^|/)[^/]*\.(?:test|spec)\.[^/]+$")
# The first addresses of the private IPv6 ranges ("fd00::1", "fe80::"): the same in every network.
TEXTBOOK_V6 = re.compile(r"(?i)(?:fc00|fd00|fe80)::[0-9a-f]{0,2}")
# RFC 1918, RFC 4193 and the link-local range, as their first address and prefix length.
PRIVATE_RANGES = {"10.0.0.0": "/8", "172.16.0.0": "/12", "192.168.0.0": "/16", "fc00::": "/7", "fd00::": "/8",
                  "fe80::": "/10"}
ROUND_OCTETS = (0, 1, 2, 3, 4, 5, 10, 20, 30, 40, 50, 99, 100, 200, 254, 255)
# Two or three leading octets of a private address and a closing dot ("10.20." in a startswith test), or a
# private address whose site octet is a placeholder ("10.%d.30.0/24"). Checked against the address plan.
ADDRESS_PREFIX = re.compile(
    r"(?<![\w.])((?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)(?:\.\d{1,3}){0,2})\.(?![\w%{*])")
ADDRESS_TEMPLATE = re.compile(
    r"(?<![\w.])(10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.(?:%[ds]|\{[^}]*\})\.(\d{1,3})(?!\d)")
CERT_BEGIN = "-----BEGIN CERTIFICATE-----"
SAN_OID = b"\x06\x03\x55\x1d\x11"
# standards/04 rule 26: the three forms a whole locator may take.
LOCATOR = re.compile(r"secret://[^\s\"'`,;)\]}|\\]*")
LOCATOR_FORMS = [re.compile(p) for p in (
    r"secret://(?:keychain|actions)/[A-Z][A-Z0-9_]*",
    r"secret://aws-sm/[A-Za-z0-9/_+=.@-]+(?:#[A-Za-z0-9_.-]+)?",
    r"secret://bitwarden/[A-Za-z0-9._%-]+/[A-Za-z0-9._%-]+(?:#[A-Za-z0-9._%-]+)?",
)]
LOCATOR_PATTERN = re.compile(r"[(\[{*$]")
LOCATOR_PROSE = re.compile(r"(?i)secret://(?:$|\.\.\.|store/item)|<|example")
PERSON_NAME = re.compile(r"[A-Z][a-z]+(?: [A-Z]\.?)? [A-Z][A-Za-z'-]+")
NOT_A_PERSON = re.compile(r"(?i)bot\b|\bactions?\b|github|claude|dependabot|copilot")
DATE = r"20\d\d-\d\d-\d\d\b"
# A dated attribution: the date sits right beside the name ("Name, 2026-12-01", "(Name, 2026-12-01)",
# "Name's ruling of 2026-12-01", "2026-12-01: Name"). Any other date on the line does not clear the name.
DATE_AFTER = re.compile(r"(?:['\u2019]s)?[\s,:;()\[\]/\u2013\u2014-]{0,4}(?:(?:ruling|decision) )?(?:on |of )?" + DATE)
DATE_BEFORE = re.compile(r"\b" + DATE + r"[\s,:;()\[\]/\u2013\u2014-]{1,4}$")
# Lines with a real MAC that make a file a device inventory (CIO ruling 2026-12-21).
INVENTORY_MIN = 3
COPYRIGHT = re.compile(r"(?i)copyright|\(c\)|©")
MADE_UP_ACCOUNT = re.compile(r"(?i)(?:svc[-_.])?(?:test|example)|jdoe")
DIRECTORY_NAME = re.compile(r"(?i)\b(?:CN|OU)=[^,=\n\"']{1,64},")
DC_PART = re.compile(r"(?i)\bDC=([\w-]{1,64})")
VLAN_ID = re.compile(r"(?i)\b(?:vlan|vid|pvid|native[ _-]vlan|access[ _-]vlan|vlan[ _-]?ids?)\b[\"']?[ \t:=#_-]{0,4}"
                     r"[\[(]?\"?(\d{1,4})")
NUMBER = re.compile(r"(?<!\d)\d{1,4}(?!\d)")
RULE = re.compile(r"(?i)\b(?:permit|deny|set (?:srcintf|dstintf|srcaddr|dstaddr|service|action))\b.*")
NAMED_OBJECT = re.compile(r"\"[A-Za-z][\w -]{2,40}\"|\b[A-Z][A-Z0-9]+(?:-[A-Z0-9]+)+\b"
                          r"|\b[A-Z][a-z]+(?:-[A-Z][a-z]+)+\b")
GENERIC_OBJECT = re.compile(r"(?i)rfc\d+[\w-]*|any|all|none|always|accept|deny|permit|enable|disable|[A-Z]{1,3}"
                            r"|dhcp-[a-z]+|bootp[cs]?")
NAME_TOKEN = re.compile(r"(?<![\w-])[A-Za-z0-9][\w-]{2,}")
PORT_PATH = re.compile(r"(?i)\b(?:tcp|udp|port)[ /:=]{1,3}\d{2,5}\b"
                       r"|https?://[^\s/\"']+/[^\s\"'<>)\]]{2,}"
                       r"|(?<=[A-Za-z.\]]\w):\d{2,5}(?![\d:.])")
LIVE_STATE_PATH = re.compile(r"(?i)(?:^|/)(?:sessions?|captures?|dumps?|transcripts?|scratch|tmp)/")

MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?(https?://[^)\s>]+)")
HTML_IMAGE = re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.IGNORECASE)
BADGE = re.compile(r"^https?://(?:img\.shields\.io|badgen\.net|[^/]+/[^?#]*badge[^/?#]*\.svg)", re.IGNORECASE)

# Cloud ids by shape (--cloud-ids). Group 1 is the id. A bare 12-digit number or GUID is not
# matched: without its context it is as likely a count or a request id.
_GUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
CLOUD_IDS = [re.compile(p, re.IGNORECASE) for p in (
    r"\barn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):",
    r"(?<!\d)(\d{12})\.(?:dkr\.ecr|signin\.aws)\b",
    r"account[_ -]?(?:id|number)\W{0,6}(\d{12})(?!\d)",
    r"\bprojects/(\d{6,})\b",
    r"project[_ -]?number\W{0,6}(\d{6,})(?!\d)",
    r"(?:tenant|subscription|directory)[_ -]?(?:id)?\W{0,8}(" + _GUID + r")",
    r"(?:/subscriptions/|/tenants/|login\.microsoftonline\.com/)(" + _GUID + r")",
)]
# Ids the vendors publish for documentation.
CLOUD_ID_EXAMPLES = {"123456789012", "111122223333", "444455556666", "000000000000",
                     "00000000-0000-0000-0000-000000000000"}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=True, errors="replace").stdout


def tracked(repo: Path) -> list[str]:
    return [p for p in git(repo, "ls-files", "-z").split("\0") if p]


def added_lines(repo: Path, base: str) -> dict[str, set[int]]:
    """File -> line numbers added since base (merge-base diff, renames followed)."""
    out: dict[str, set[int]] = {}
    current = None
    for line in git(repo, "diff", "--unified=0", "--no-color", "-M", f"{base}...HEAD").splitlines():
        if line.startswith("+++ "):
            path = line[4:]
            current = path[2:] if path.startswith("b/") else None
            if current is not None:
                out.setdefault(current, set())
        elif line.startswith("@@") and current is not None:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, count = int(m.group(1)), int(m.group(2) or "1")
            out[current].update(range(start, start + count))
    return out


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > MAX_BYTES or b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def wiki_ignores_restricted(repo: Path) -> bool:
    f = repo / WIKI_IGNORE
    if not f.is_file():
        return False
    for raw in f.read_text(encoding="utf-8", errors="replace").splitlines():
        entry = raw.strip().lstrip("/")
        if entry in IGNORE_ENTRIES:
            return True
    return False


def pattern_mac(digits: str) -> bool:
    """True for twelve hex digits whose bytes repeat or count by a fixed step, or that begin deadbeef."""
    b = [int(digits[i:i + 2], 16) for i in range(0, 12, 2)]
    return len({(b[i + 1] - b[i]) % 256 for i in range(5)}) == 1 or digits.startswith("deadbeef")


def textbook(address: str) -> bool:
    """True for a private IPv4 address that is the same in every network, or that is made up on sight."""
    a, b, c, d = (int(x) for x in address.split("."))
    if (c, d) == (0, 0) or (b, c, d) in ((0, 0, 1), (0, 0, 2), (1, 1, 1), (10, 10, 10), (0, 1, 1)):
        return True                                 # a block, or the first hosts of 10.0.0.0/8
    if (a == 192 and c in (0, 1, 2, 100) and d in (0, 1, 2, 10, 100, 254, 255)) or (a, b, c) == (172, 16, 0):
        return True                                 # the home-router and first-block addresses
    if b == c == d or (c == b + 1 and d == c + 1) or (b, c) == (0, 0):
        return True                                 # repeated or counting octets
    return all(x in ROUND_OCTETS for x in (b, c, d)) and len({b, c, d}) <= 2


def is_private_range(line: str, m: re.Match) -> bool:
    """True when the match is one of the private ranges itself, written as a range ("10.0.0.0/8", "fc00::/7")."""
    length = PRIVATE_RANGES.get(m.group(0).lower())
    return bool(length) and line.startswith(length, m.end()) and not line[m.end() + len(length):][:1].isdigit()


def real_macs(line: str, skip_pattern: bool = False) -> set[str]:
    """The MAC addresses on the line outside the documentation ranges, as twelve hex digits."""
    out = set()
    for pattern in (MAC, MAC_DOTTED):
        for m in pattern.finditer(line):
            digits = re.sub(r"[^0-9a-f]", "", m.group(0).lower())
            if not digits.startswith(DOC_MAC_PREFIXES) and not (skip_pattern and pattern_mac(digits)):
                out.add(digits)
    return out


def has_real_mac(line: str, skip_pattern: bool = False) -> bool:
    """True when the line holds a MAC address outside the documentation ranges."""
    return bool(real_macs(line, skip_pattern))


def restricted_parts(line: str, hosts: list[re.Pattern[str]]) -> list[str]:
    """The ENTRIES keys of what the line holds by the three plain patterns; empty when it holds none.

    No part is switched and nothing is cleared here. findings() reads a line with Scanner.restricted,
    which applies the caller's parts on top of the same patterns.
    """
    parts = []
    if PRIVATE_V4.search(line) or PRIVATE_V6.search(line):
        parts.append("address")
    if has_real_mac(line):
        parts.append("mac")
    if any(h.search(line) for h in hosts):
        parts.append("hostname")
    return parts


def has_cloud_id(line: str) -> bool:
    return any(m.group(1).lower() not in CLOUD_ID_EXAMPLES for p in CLOUD_IDS for m in p.finditer(line))


def _alternation(words) -> str:
    return "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))


def norm_rule(text: str) -> str:
    """A rule with its numbers and addresses replaced, quotes dropped, spacing and case folded."""
    return re.sub(r"\s+", " ", re.sub(r"[\d.]+(?:/\d+)?", "N", text.replace('"', ""))).strip().lower()


def rule_tail(line: str) -> tuple[str, str]:
    """(the rule as written, the rule normalised) from its first keyword to the end of the line; ("", "") if none."""
    m = RULE.search(line)
    if not m:
        return "", ""
    raw = re.sub(r"\\n.*$", "", m.group(0))
    return raw, norm_rule(re.sub(r"[\"',)\]};]+\s*$", "", raw))


class Facts:
    """What a facts folder holds, in the check's input format (--facts). A file that is absent leaves its fact None."""

    def __init__(self, folder: Path | None) -> None:
        def load(name: str):
            f = folder / f"{name}.json" if folder else None
            return json.loads(f.read_text(encoding="utf-8")) if f and f.is_file() else None

        sites, vlans, subnets, devices, rules = (load(n) for n in ("sites", "vlans", "subnets", "devices", "acl_rules"))
        self.sites = set(sites) if sites is not None else None
        self.vlans = ({str(k): v["name"].lower() for k, v in vlans.items() if isinstance(v, dict) and v.get("name")}
                      if vlans is not None else None)
        self.subnets = ([ipaddress.ip_network(x["cidr"], strict=False) for x in subnets]
                        if subnets is not None else None)
        self.devices = ({k.lower(): (v.get("class") if isinstance(v, dict) else None) for k, v in devices.items()}
                        if devices is not None else None)
        self.acl_rules = ({rule_tail(x)[1] for x in rules} - {""} if rules is not None else None)


class Options:
    """Which parts run, and the inputs the caller gave them."""

    def __init__(self, parts=(), netbios=(), sites=(), public_hosts=(), facts: Path | None = None,
                 people=()) -> None:
        self.on, self.warn = set(DEFAULT_PARTS), set()
        for token in parts:
            name = token.lstrip("-?")
            if name not in PARTS:
                raise ValueError(f"unknown part: {name} (known: {', '.join(PARTS)})")
            if token.startswith("-"):
                self.on.discard(name)
            else:
                self.on.add(name)
                (self.warn.add if token.startswith("?") else self.warn.discard)(name)
        self.netbios = list(netbios)
        self.people = list(people)
        self.public_hosts = {h.lower().rstrip(".") for h in public_hosts}
        self.facts = Facts(facts)
        self.sites = set(sites) | (self.facts.sites or set())

    def not_run(self, domains: list[str]) -> list[str]:
        """One phrase per missing input, naming the parts that are on and could not run for want of it."""
        out = []
        no_fact = sorted(p for p in self.on if p in NEEDS_FACT and getattr(self.facts, NEEDS_FACT[p]) is None)
        if "vlan-map" in self.on and not self.sites and not self.facts.vlans:
            no_fact = sorted(no_fact + ["vlan-map"])
        if no_fact:
            out.append(f"{', '.join(no_fact)} (no facts)")
        no_site = sorted(p for p in self.on if p in NEEDS_SITES and not self.sites)
        if no_site:
            out.append(f"{', '.join(no_site)} (no site codes)")
        no_domain = sorted(p for p in self.on if p in NEEDS_DOMAIN and not domains)
        if "account" in self.on and not domains and not self.netbios:
            no_domain = sorted(no_domain + ["account"])
        if no_domain:
            out.append(f"{', '.join(no_domain)} (no internal domain)")
        return out


class Scanner:
    """Reads one line at a time and says which parts found something on it."""

    def __init__(self, domains: list[str], opts: Options, authors: list[str]) -> None:
        self.on, facts = opts.on, opts.facts
        self.public = opts.public_hosts
        self.hosts = [re.compile(r"(?<![@\w.-])[\w-]+(?:\.[\w-]+)*\." + re.escape(d) + r"\b", re.IGNORECASE)
                      for d in domains]
        self.plan = facts.subnets if "address-plan" in self.on else None
        self.v6_plan = [n for n in facts.subnets or [] if n.version == 6]
        self.prefix_plan = facts.subnets if "address-prefix" in self.on else None
        self.principals = [re.compile(r"(?<![\w.@-])([A-Za-z0-9._$/-]{2,})@(?:[A-Z0-9-]+\.)*" + re.escape(d.upper())
                                      + r"(?![\w.])") for d in domains]
        self.domain_accounts = [re.compile(r"(?<![\w\\])" + re.escape(n) + r"\\{1,2}([A-Za-z0-9._$-]{2,64})(?![\w\\])",
                                           re.IGNORECASE) for n in opts.netbios]
        self.domains = [d.lower() for d in domains]
        sites = _alternation(opts.sites)
        self.site = re.compile(r"(?<![\w-])(?:" + sites + r")(?!\w)") if sites else None
        self.device_shape = (re.compile(r"(?i)(?<![\w-])(?:" + sites + r")-(?:MDF|IDF|CORE|RTR|SW|FW)(?![a-z])[\w-]*")
                             if sites and "device-shape" in self.on else None)
        self.endpoint_shape = (re.compile(r"(?i)(?<![\w-])(?:(?:" + sites + r")-(?:AP|IOT)(?![a-z])[\w-]*|AP(?:"
                                          + sites + r")-[\w-]+)") if sites and "endpoint-shape" in self.on else None)
        self.devices = {}
        for part, backbone in (("device-name", True), ("endpoint-name", False)):
            if part in self.on and facts.devices is not None:
                self.devices.update({n: part for n, cls in facts.devices.items() if (cls != "endpoint") == backbone})
        names = _alternation(n for n in (facts.vlans or {}).values() if len(n) >= 4)
        self.vlan_names = re.compile(r"(?i)(?<![\w-])(" + names + r")(?![\w-])") if names else None
        self.vlan_ids = {name: vid for vid, name in (facts.vlans or {}).items()}
        self.rules = facts.acl_rules if "rule-content" in self.on else None
        people = [a for a in list(authors) + opts.people if PERSON_NAME.fullmatch(a) and not NOT_A_PERSON.search(a)]
        names = set(people) | {a.split()[0] for a in people if len(a.split()[0]) >= 3}
        words = _alternation(names | {n.upper() for n in names})
        # A hyphen and a lower-case word after the name ("Name-authored") still names the person; a hyphen and a
        # capital is a hyphenated surname, someone else.
        self.people = (re.compile(r"(?<![\w-])(?:" + words + r")(?!\w|-[A-Z])")
                       if words and "person" in self.on else None)

    def _in_plan(self, text: str, plan) -> bool:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return False
        return any(address in net for net in plan if net.version == address.version)

    def _address(self, line: str, test: bool) -> bool:
        clear = "textbook" in self.on
        for m in PRIVATE_V4.finditer(line):
            if any(int(x) > 255 for x in m.group(0).split(".")):
                continue                            # no address has an octet above 255
            if "version" in self.on and (VERSION_BEFORE.search(line[max(0, m.start() - 40):m.start()])
                                         or VERSION_AFTER.match(line, m.end())):
                continue
            if clear and (is_private_range(line, m) or (test and textbook(m.group(0)))):
                continue
            if self.plan is None or self._in_plan(m.group(0), self.plan):
                return True
        for m in PRIVATE_V6.finditer(line):
            if clear and (is_private_range(line, m) or (test and TEXTBOOK_V6.fullmatch(m.group(0)))):
                continue
            if test and "test-ipv6" in self.on and not self._in_plan(m.group(0), self.v6_plan):
                continue
            if self.plan is None or self._in_plan(m.group(0), self.plan):
                return True
        return False

    def _address_prefix(self, line: str) -> bool:
        plan = [n for n in self.prefix_plan if n.version == 4]
        for m in ADDRESS_PREFIX.finditer(line):
            octets = m.group(1).split(".")
            before = line[max(0, m.start() - 40):m.start()]
            if len(octets) < 2 or m.group(1) == "192.168" or VERSION_BEFORE.search(before):
                continue
            base = ".".join(octets + ["0"] * (4 - len(octets)))
            net = ipaddress.ip_network(f"{base}/{8 * len(octets)}", strict=False)
            if any(net.overlaps(n) for n in plan):
                return True
        for m in ADDRESS_TEMPLATE.finditer(line):
            head, last = m.group(1), m.group(2)
            if "." in head or int(last) > 255:
                continue
            nets = (ipaddress.ip_network(f"{head}.{o}.{last}.0/24") for o in range(256))
            if sum(1 for net in nets if any(net.overlaps(n) for n in plan)) >= 2:
                return True
        return False

    def _hostname(self, line: str) -> bool:
        return any(m.group(0).lower() not in self.public for h in self.hosts for m in h.finditer(line))

    def _account(self, line: str) -> bool:
        names = [m.group(1) for rx in self.principals + self.domain_accounts for m in rx.finditer(line)]
        escapes = line.count("\\n") >= 2             # "...\nnext\nlast": a string with line breaks, not an account
        if any(not MADE_UP_ACCOUNT.match(n) and not re.match(r"[ntr](?:[A-Z]|$)", n)
               and not (escapes and n.startswith("n")) for n in names):
            return True
        if self.domains and DIRECTORY_NAME.search(line):
            dns = ".".join(DC_PART.findall(line)).lower()
            return any(dns == d or dns.endswith("." + d) for d in self.domains)
        return False

    def _device_names(self, line: str) -> set[str]:
        found = set()
        for m in NAME_TOKEN.finditer(line):
            token = m.group(0).lower().rstrip("-_")
            part = self.devices.get(token)
            if part is None and token.count("-") >= 3:
                cuts = [i for i, ch in enumerate(token) if ch in "-_"][2:]
                part = next((self.devices[token[:i]] for i in cuts if token[:i] in self.devices), None)
            if part:
                found.add(part)
        return found

    def _vlan_map(self, line: str) -> bool:
        if not any(1 <= int(m.group(1)) <= 4094 for m in VLAN_ID.finditer(line)):
            return False
        if self.site and self.site.search(line):
            return True
        if self.vlan_names:
            ids = set(NUMBER.findall(line))
            return any(self.vlan_ids.get(m.group(1).lower()) in ids for m in self.vlan_names.finditer(line))
        return False

    def _rule_content(self, line: str) -> bool:
        raw, rule = rule_tail(line)
        return bool(rule) and rule in self.rules and any(
            not GENERIC_OBJECT.fullmatch(x.strip('"')) for x in NAMED_OBJECT.findall(raw))

    def restricted(self, line: str, test: bool = False) -> list[str]:
        """The PARTS names of the restricted detail the line holds; empty when it holds none.

        `test` says the line is in a test file, where a textbook address is not a finding.
        """
        on, found = self.on, []
        if "address" in on and self._address(line, test):
            found.append("address")
        if "mac" in on and has_real_mac(line, "pattern-mac" in on):
            found.append("mac")
        if "hostname" in on and self.hosts and self._hostname(line):
            found.append("hostname")
        if "account" in on and (self.principals or self.domain_accounts) and self._account(line):
            found.append("account")
        if self.prefix_plan is not None and self._address_prefix(line):
            found.append("address-prefix")
        if self.devices:
            found += sorted(self._device_names(line))
        if self.device_shape and self.device_shape.search(line):
            found.append("device-shape")
        if self.endpoint_shape and self.endpoint_shape.search(line):
            found.append("endpoint-shape")
        if "vlan-map" in on and (self.site or self.vlan_names) and self._vlan_map(line):
            found.append("vlan-map")
        if self.rules is not None and self._rule_content(line):
            found.append("rule-content")
        if found and "port-path" in on and PORT_PATH.search(line):
            found.append("port-path")
        return found

    def certificates(self, text: str) -> list[int]:
        """Line numbers of the certificates in a PEM text that name a private address or an internal host."""
        out, begin, body = [], 0, []
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip() == CERT_BEGIN:
                begin, body = n, []
            elif line.strip() == "-----END CERTIFICATE-----" and begin:
                try:
                    der = base64.b64decode("".join(body))
                except ValueError:
                    der = b""
                if self._certificate_names_internal(der):
                    out.append(begin)
                begin = 0
            elif begin:
                body.append(line.strip())
        return out

    def _certificate_names_internal(self, der: bytes) -> bool:
        if self.hosts and self._hostname(der.decode("latin-1")):
            return True
        i = der.find(SAN_OID)
        if i < 0:
            return False
        try:
            i += len(SAN_OID)
            if der[i] == 0x01:                      # the "critical" flag
                i += 3
            _, inner, _ = _tlv(der, i)              # the OCTET STRING that wraps the names
            _, i, end = _tlv(der, inner)            # the SEQUENCE of names
            while i < end:
                tag, start, stop = _tlv(der, i)
                if tag == 0x87 and stop - start in (4, 16):
                    address = ipaddress.ip_address(der[start:stop])
                    text = str(address)
                    if PRIVATE_V4.fullmatch(text) or (address.version == 6 and PRIVATE_V6.fullmatch(text)):
                        return True
                i = stop
        except (IndexError, ValueError):
            pass
        return False

    def locator(self, line: str) -> bool:
        """True when the line holds a secret:// locator that names an item and matches none of rule 26's forms."""
        for m in LOCATOR.finditer(line):
            token = m.group(0).rstrip(".:?!")
            if line[:m.start()].endswith("^") or LOCATOR_PATTERN.search(token):
                continue                            # a regular expression for the form, not a locator
            if not LOCATOR_PROSE.search(token) and not any(f.fullmatch(token) for f in LOCATOR_FORMS):
                return True
        return False

    def person(self, line: str) -> bool:
        """True when the line names a commit author of this repo outside a dated attribution."""
        if COPYRIGHT.search(line):
            return False
        return any(not DATE_AFTER.match(line, m.end()) and not DATE_BEFORE.search(line[:m.start()])
                   for m in self.people.finditer(line))


def _tlv(der: bytes, i: int) -> tuple[int, int, int]:
    """(tag, start of the value, end of the value) of the DER element at i."""
    tag, first = der[i], der[i + 1]
    if first < 0x80:
        return tag, i + 2, i + 2 + first
    count = first & 0x7F
    return tag, i + 2 + count, i + 2 + count + int.from_bytes(der[i + 2:i + 2 + count], "big")


def commit_authors(repo: Path) -> list[str]:
    """The author names in the history of HEAD; empty when there is none."""
    r = subprocess.run(["git", "-C", str(repo), "log", "--format=%an", "HEAD"], capture_output=True, text=True,
                       errors="replace", check=False)
    return sorted(set(r.stdout.splitlines())) if r.returncode == 0 else []


def findings(repo: Path, domains: list[str], cloud_ids: bool = False,
             parts: dict[tuple[str, int], list[str]] | None = None,
             opts: Options | None = None) -> list[tuple[str, int, str]]:
    """(file, line, kind) for every finding; line 0 for a whole-repo finding.

    When `parts` is given it is filled with (file, line) -> the PARTS names found on each restricted line.
    `opts` says which parts run and carries their inputs; without it the default parts run.
    """
    opts = opts or Options()
    scan = Scanner(domains, opts, commit_authors(repo) if "person" in opts.on else [])
    parts = {} if parts is None else parts
    out: list[tuple[str, int, str]] = []
    files = tracked(repo)
    if any(p.startswith(RESTRICTED_DIR) for p in files) and not wiki_ignores_restricted(repo):
        out.append((WIKI_IGNORE, 0, "wiki-ignore"))
    for rel in files:
        text = read_text(repo / rel)
        if text is None:
            continue
        restricted = rel.startswith(RESTRICTED_DIR) or rel.lower().endswith(IAC)
        markdown = rel.lower().endswith(MARKDOWN)
        live = ["live-state"] if "live-state" in opts.on and LIVE_STATE_PATH.search(rel) else []
        test = bool(TEST_PATH.search(rel))
        # A licence or notice file keeps its names (standards/04 rule 19 (i)); docs/restricted/ is not read for
        # names, as it is not read for network detail.
        named = not rel.startswith(RESTRICTED_DIR) and not rel.rsplit("/", 1)[-1].upper().startswith(
            ("LICENSE", "LICENCE", "NOTICE", "COPYING", "AUTHORS"))
        if "certificate" in opts.on and not restricted and CERT_BEGIN in text:
            for n in scan.certificates(text):
                out.append((rel, n, "restricted"))
                parts[(rel, n)] = ["certificate"] + live
        lines = text.splitlines()
        # One MAC is not a device inventory: below INVENTORY_MIN distinct real MACs, the file's MACs are cleared.
        lone_mac = "lone-mac" in opts.on and not restricted and len(set().union(
            *(real_macs(ln, "pattern-mac" in opts.on) for ln in lines if ALLOW not in ln))) < INVENTORY_MIN
        for n, line in enumerate(lines, 1):
            here = scan.restricted(line, test) if not restricted and ALLOW not in line else []
            if lone_mac and "mac" in here:
                here = [p for p in here if p != "mac"]
                if all(p in RIDERS for p in here):
                    here = []
            if here:
                out.append((rel, n, "restricted"))
                parts[(rel, n)] = here + live
            if "locator" in opts.on and "secret://" in line and scan.locator(line):
                out.append((rel, n, "locator"))
            if scan.people and named and scan.person(line):
                out.append((rel, n, "person"))
            if markdown:
                for url in MD_IMAGE.findall(line) + HTML_IMAGE.findall(line):
                    if not BADGE.match(url):
                        out.append((rel, n, "image"))
                        break
            if cloud_ids and has_cloud_id(line):
                out.append((rel, n, "cloud-id"))
    return out


RESTRICTED_FIX = ("move it there or use a made-up value such as 192.0.2.10 or the documentation MAC "
                  "00:00:5E:00:53:01 (standards/22 Part E)")
MESSAGE = {
    "restricted": "restricted network detail (private address, MAC or internal hostname) outside docs/restricted/; "
                  + RESTRICTED_FIX,
    "wiki-ignore": "docs/restricted/ exists but .openwikiignore doesn't list it (standards/22 Part E)",
    "image": "Markdown image from an outside URL; commit the image next to the document "
             "and use a relative path (standards/22 rule 3)",
    "cloud-id": "cloud account, project, tenant or subscription id; a public repo carries none "
                "(standards/22 Part E)",
    "locator": "a secret:// locator that matches none of the forms of standards/04 rule 26 "
               "(keychain or actions: an upper-case variable name; aws-sm: the secret's name; "
               "bitwarden: collection/item); write the entry's real name in its store's form",
    "person": "the name of a person who commits to this repo, outside a dated attribution; "
              "write the role, or the name with the date of the decision (standards/04 rule 19)",
}


def message(kind: str, parts: list[str] | None) -> str:
    """The text of one finding. A restricted finding says what was found and cites the rule that names it."""
    if kind != "restricted" or not parts:
        return MESSAGE[kind]
    what = "; ".join(f"{PARTS[p][1]} ({PARTS[p][2]})" for p in parts)
    return f"restricted network detail outside docs/restricted/: {what}; {RESTRICTED_FIX}"


def read_names(path: Path, whole_line: bool = False) -> list[str]:
    """Names from a file: one per line (# starts a comment line), or the `hosts[].name` of a public_hosts.json.

    A host name is the first word of its line; with `whole_line` the name is the line (a person's full name).
    """
    text = path.read_text(encoding="utf-8")
    if text.lstrip().startswith("{"):
        return [h["name"] for h in json.loads(text).get("hosts", []) if isinstance(h, dict) and h.get("name")]
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    return lines if whole_line else [ln.split()[0] for ln in lines]


def main(argv: list[str]) -> int:
    args = list(argv)
    if not args:
        print(__doc__.split("\n\n")[1])
        return 2
    repo, base, domains, cloud_ids = Path(args.pop(0)), None, [], False
    parts, netbios, sites, public, people, facts = [], [], [], [], [], None
    while args:
        flag = args.pop(0)
        if flag == "--base" and args:
            base = args.pop(0)
        elif flag == "--domain" and args:
            domains.append(args.pop(0))
        elif flag == "--cloud-ids":
            cloud_ids = True
        elif flag == "--parts" and args:
            parts += args.pop(0).replace(",", " ").split()
        elif flag == "--netbios" and args:
            netbios.append(args.pop(0))
        elif flag == "--site" and args:
            sites.append(args.pop(0))
        elif flag in ("--public-hosts", "--people", "--facts") and args:
            path = Path(args.pop(0))
            if not path.exists():
                print(f"{flag}: nothing at the path given")
                return 2
            if flag == "--facts":
                facts = path
            else:
                (public if flag == "--public-hosts" else people).extend(read_names(path, flag == "--people"))
        else:
            print(f"unknown argument: {flag}")
            return 2
    try:
        opts = Options(parts, netbios, sites, public, facts, people)
    except ValueError as e:
        print(e)
        return 2
    named: dict[tuple[str, int], list[str]] = {}
    found = findings(repo, domains, cloud_ids, named, opts)
    added = added_lines(repo, base) if base else {}

    def warn_only(f: tuple[str, int, str]) -> bool:
        if f[2] in ("locator", "person"):
            return f[2] in opts.warn
        makers = [p for p in named.get((f[0], f[1]), []) if p not in RIDERS]
        return f[2] == "restricted" and bool(makers) and all(p in opts.warn for p in makers)

    failing = [f for f in found if base and f[2] != "cloud-id" and not warn_only(f)
               and (f[2] == "wiki-ignore" or f[1] in added.get(f[0], ()))]
    rest = [f for f in found if f not in failing]
    for rel, n, kind in failing:
        loc = f"file={rel}" + (f",line={n}" if n else "")
        print(f"::error {loc}::{message(kind, named.get((rel, n)))}")
    for f in rest[:MAX_WARNINGS]:
        rel, n, kind = f
        loc = f"file={rel}" + (f",line={n}" if n else "")
        why = ("not enforced yet" if kind == "cloud-id" else "warn-only part" if warn_only(f)
               else "already in the repo")
        print(f"::warning {loc}::{message(kind, named.get((rel, n)))} ({why}; not failing this run)")
    counts = {k: sum(1 for f in found if f[2] == k) for k in MESSAGE}
    not_run = opts.not_run(domains)
    print(f"docs boundary: {len(failing)} failing, {len(rest)} existing "
          f"(restricted {counts['restricted']}, image {counts['image']}, wiki-ignore {counts['wiki-ignore']}"
          + (f", cloud-id {counts['cloud-id']}" if cloud_ids else "")
          + "".join(f", {k} {counts[k]}" for k in ("locator", "person") if k in opts.on) + ")"
          + (f"; not run: {'; '.join(not_run)}" if not_run else ""))
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
