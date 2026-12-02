# ABOUTME: Checks that each app module's stateful resource carries a literal prevent_destroy = true
# ABOUTME: (standards/08 "prevent_destroy"); terraform test can't read a lifecycle block, so this reads main.tf.
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]

# Module -> its stateful resource (08 "prevent_destroy" type list).
STATEFUL = {
    "app-key": ("aws_kms_key", "this"),
    "dynamodb-table": ("aws_dynamodb_table", "this"),
    "s3-bucket": ("aws_s3_bucket", "this"),
}


def strip_strings_and_comments(text):
    """Blanks string literals and comments, so braces inside them don't count."""
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r"(?m)(#|//).*$", "", text)
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def block_body(text, header):
    """The text between a block header's opening brace and its matching closing brace."""
    match = re.search(header, text)
    assert match, f"no block matching {header}"
    depth, start = 0, match.end() - 1
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    raise AssertionError(f"block {header} never closes")


def resource_body(text, rtype, rname):
    """The body of resource "<rtype>" "<rname>": the header is found with comment lines dropped,
    then braces are matched from its opening brace with strings and comments blanked."""
    raw = re.sub(r"(?m)^\s*#.*$", "", text)
    header = rf'resource\s+"{rtype}"\s+"{rname}"\s*{{'
    match = re.search(header, raw)
    assert match, f'no resource "{rtype}" "{rname}"'
    rest = strip_strings_and_comments(raw[match.end() - 1:])
    return block_body(rest, r"\{")


@pytest.mark.parametrize("module", sorted(STATEFUL))
def test_stateful_resource_has_literal_prevent_destroy(module):
    rtype, rname = STATEFUL[module]
    text = (ROOT / "modules" / module / "main.tf").read_text()
    body = resource_body(text, rtype, rname)
    lifecycle = block_body(body, r"\blifecycle\s*\{")
    assert re.search(r"(?m)^\s*prevent_destroy\s*=\s*true\s*$", lifecycle), (
        f"modules/{module}: {rtype}.{rname} needs lifecycle {{ prevent_destroy = true }} as a literal")


def test_block_body_ignores_braces_in_strings():
    text = 'resource "aws_s3_bucket" "this" {\n  bucket = "${var.name}}"\n  lifecycle {\n    prevent_destroy = true\n  }\n}\n'
    body = resource_body(text, "aws_s3_bucket", "this")
    assert "prevent_destroy = true" in block_body(body, r"\blifecycle\s*\{")


def test_variable_reference_is_not_a_literal():
    text = 'resource "aws_s3_bucket" "this" {\n  lifecycle {\n    prevent_destroy = var.keep\n  }\n}\n'
    lifecycle = block_body(resource_body(text, "aws_s3_bucket", "this"), r"\blifecycle\s*\{")
    assert not re.search(r"(?m)^\s*prevent_destroy\s*=\s*true\s*$", lifecycle)
