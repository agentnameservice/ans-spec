"""Tests for registries/scan.py.

Run with ``python3 -I -m unittest discover -s registries`` from the repository root.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

import scan

TL = "https://tl.example.com"
ORIGIN = "tl.example.com"
KEY_HASH = "c9e2f584"
KEY_MATERIAL = (
    "AjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJiE0eriKUOYbYrXerJlCJv6TZGEglLkPOHo"
    "+bEieNtPsL2FjuXfRCZbYF3RCwqF/99iDVxIUHJWTcW3KXqbiCU="
)
ROOT_KEYS = f"{ORIGIN}+{KEY_HASH}+{KEY_MATERIAL}\n".encode()
ROOT_HASH = base64.b64encode(bytes(32)).decode()
CA_URL = "https://tl.example.com/ca.pem"
CA_BYTES = b"-----BEGIN CERTIFICATE-----\n"
ROUTES = ("/root-keys", "/checkpoint", "/v1/log/checkpoint")
KEYS = {KEY_HASH: ORIGIN}


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def signature_line(name: str = ORIGIN, key_hash: str = KEY_HASH) -> str:
    return f"— {name} {b64(bytes.fromhex(key_hash) + b'signature')}\n"


def note(body: str = f"{ORIGIN}\n15\n{ROOT_HASH}\n", signatures: str | None = None) -> bytes:
    return f"{body}\n{signature_line() if signatures is None else signatures}".encode()


def checkpoint_json(**overrides: object) -> bytes:
    view = dict.fromkeys(scan.CHECKPOINT_JSON_REQUIRED, "x") | {"originName": ORIGIN} | overrides
    return json.dumps(view).encode()


def responses(**overrides: bytes | Exception) -> scan.Fetch:
    served: dict[str, bytes | Exception] = {
        f"{TL}/root-keys": ROOT_KEYS,
        f"{TL}/checkpoint": note(),
        f"{TL}/v1/log/checkpoint": checkpoint_json(),
        CA_URL: CA_BYTES,
    }
    served.update({f"{TL}{route}": body for route, body in overrides.items()})

    def fetch(url: str) -> bytes:
        body = served[url]
        if isinstance(body, Exception):
            raise body
        return body

    return fetch


class ParseRootKeysTest(unittest.TestCase):
    def test_accepts(self) -> None:
        spki = base64.b64decode(KEY_MATERIAL)[1:]
        cases = [
            ("key-type octet", ROOT_KEYS),
            ("bare SubjectPublicKeyInfo", f"{ORIGIN}+{KEY_HASH}+{b64(spki)}\n".encode()),
            ("upper-case key hash", f"{ORIGIN}+{KEY_HASH.upper()}+{KEY_MATERIAL}\n".encode()),
            ("two lines for one key", ROOT_KEYS * 2),
        ]
        for name, body in cases:
            with self.subTest(name):
                self.assertEqual(scan.parse_root_keys(body), {KEY_HASH: ORIGIN})

    def test_rejects(self) -> None:
        cases = [
            ("empty body", b"", "no verifier lines"),
            ("no separators", b"tl.example.com\n", "line 1 is not <name>"),
            ("no name", f"+{KEY_HASH}+{KEY_MATERIAL}\n".encode(), "line 1 is not <name>"),
            ("key not base64", f"{ORIGIN}+{KEY_HASH}+!!!\n".encode(), "line 1 key is not base64"),
            ("not a P-256 key", f"{ORIGIN}+{KEY_HASH}+{b64(bytes(91))}\n".encode(), "not an uncompressed P-256"),
            (
                "key hash disagrees",
                f"{ORIGIN}+00000000+{KEY_MATERIAL}\n".encode(),
                f"declares key hash '00000000', its key hashes to {KEY_HASH}",
            ),
            ("second line malformed", ROOT_KEYS + b"junk\n", "line 2 is not <name>"),
            (
                "compressed point",
                f"{ORIGIN}+{KEY_HASH}+{b64(scan.P256_SPKI_PREFIX[:-1] + bytes(65))}\n".encode(),
                "not an uncompressed P-256",
            ),
            (
                "one key under two names",
                ROOT_KEYS + f"other.example+{KEY_HASH}+{KEY_MATERIAL}\n".encode(),
                f"line 2 publishes key {KEY_HASH} under a second name",
            ),
        ]
        for name, body, message in cases:
            with self.subTest(name), self.assertRaisesRegex(ValueError, message):
                scan.parse_root_keys(body)


class CheckCheckpointTest(unittest.TestCase):
    def test_accepts(self) -> None:
        cases = [
            ("signed by a published key", note(), KEYS),
            ("extension line", note(f"{ORIGIN}\n15\n{ROOT_HASH}\nextension\n"), KEYS),
            ("published key among other signers", note(signatures=signature_line("witness", "00000000") + signature_line()), KEYS),
            ("keys unavailable", note(signatures=signature_line("witness", "00000000")), None),
        ]
        for name, body, keys in cases:
            with self.subTest(name):
                self.assertEqual(scan.check_checkpoint(body, keys), ORIGIN)

    def test_rejects(self) -> None:
        cases = [
            ("no signature block", f"{ORIGIN}\n15\n{ROOT_HASH}\n".encode(), "not a signed note"),
            ("signature block not newline-terminated", note()[:-1], "not a signed note"),
            ("body too short", note(f"{ORIGIN}\n15\n"), "not a signed note"),
            ("empty origin", note(f"\n15\n{ROOT_HASH}\n"), "not a signed note"),
            ("tree size not decimal", note(f"{ORIGIN}\n0x0f\n{ROOT_HASH}\n"), "tree size is not a decimal integer"),
            ("root hash not base64", note(f"{ORIGIN}\n15\n!!!\n"), "root hash is not base64"),
            ("root hash wrong length", note(f"{ORIGIN}\n15\n{b64(bytes(16))}\n"), "root hash is not 32 bytes"),
            ("no em dash", note(signatures=f"- {ORIGIN} {b64(bytes(8))}\n"), "signature line 1 is not"),
            ("no signer name", note(signatures=f"— {b64(bytes(8))}\n"), "signature line 1 is too short"),
            ("empty signer name", note(signatures=f"—  {b64(bytes(8))}\n"), "signature line 1 is not"),
            ("signature not base64", note(signatures=f"— {ORIGIN} !!!\n"), "signature line 1 is not base64"),
            ("signature too short", note(signatures=f"— {ORIGIN} {b64(bytes(4))}\n"), "signature line 1 is too short"),
            ("second signature line malformed", note(signatures=signature_line() + "junk\n"), "signature line 2 is not"),
            ("key not published", note(signatures=signature_line(key_hash="00000000")), "no signature line is by a /root-keys key"),
            ("signer is not the origin", note(signatures=signature_line("witness")), "no signature line is by a /root-keys key"),
            ("key published under another name", note(f"other.example\n15\n{ROOT_HASH}\n", signature_line("other.example")), "named 'other.example'"),
        ]
        for name, body, message in cases:
            with self.subTest(name), self.assertRaisesRegex(ValueError, message):
                scan.check_checkpoint(body, KEYS)


class CheckCheckpointJsonTest(unittest.TestCase):
    def test_accepts(self) -> None:
        for name, origin in [("origin matches", ORIGIN), ("origin unavailable", None)]:
            with self.subTest(name):
                scan.check_checkpoint_json(checkpoint_json(), origin)

    def test_rejects(self) -> None:
        without = json.loads(checkpoint_json())
        del without["logSize"], without["signatures"]
        cases = [
            ("not an object", b"[]", "missing logSize, rootHash"),
            ("missing fields", json.dumps(without).encode(), "missing logSize, signatures"),
            ("origin differs", checkpoint_json(originName="other.example"), "originName 'other.example' is not the /checkpoint origin"),
        ]
        for name, body, message in cases:
            with self.subTest(name), self.assertRaisesRegex(ValueError, message):
                scan.check_checkpoint_json(body, ORIGIN)


class ScanTest(unittest.TestCase):
    def test_scan_tl(self) -> None:
        cases = [
            ("conforming", {}, []),
            (
                "unreachable",
                dict.fromkeys(("/root-keys", "/checkpoint", "/v1/log/checkpoint"), OSError("timed out")),
                ["/root-keys: timed out", "/checkpoint: timed out", "/v1/log/checkpoint: timed out"],
            ),
            (
                "root-keys malformed, checkpoint still checked for shape",
                {"/root-keys": b"junk\n"},
                ["/root-keys: line 1 is not <name>+<key hash>+<base64 key>"],
            ),
            (
                "checkpoint signed by an unpublished key",
                {"/checkpoint": note(signatures=signature_line(key_hash="00000000"))},
                [f"/checkpoint: no signature line is by a /root-keys key named {ORIGIN!r}"],
            ),
            (
                "JSON view names another origin",
                {"/v1/log/checkpoint": checkpoint_json(originName="other.example")},
                [f"/v1/log/checkpoint: originName 'other.example' is not the /checkpoint origin {ORIGIN!r}"],
            ),
            (
                "JSON view is not JSON",
                {"/v1/log/checkpoint": b"<html>"},
                ["/v1/log/checkpoint: Expecting value: line 1 column 1 (char 0)"],
            ),
            (
                "connection dropped mid-response",
                {"/root-keys": http.client.IncompleteRead(b"")},
                ["/root-keys: IncompleteRead(0 bytes read)"],
            ),
            (
                "root-keys is not text",
                {"/root-keys": b"\xff"},
                ["/root-keys: 'utf-8' codec can't decode byte 0xff in position 0: invalid start byte"],
            ),
        ]
        for name, overrides, expected in cases:
            with self.subTest(name):
                self.assertEqual(scan.scan_tl(TL, responses(**overrides)), expected)

    def test_scan_tl_reports_json_nested_too_deeply_to_parse(self) -> None:
        problems = scan.scan_tl(TL, responses(**{"/v1/log/checkpoint": b"[" * 200_000}))
        self.assertEqual([problem.partition(":")[0] for problem in problems], ["/v1/log/checkpoint"])

    def test_scan_identity_ca(self) -> None:
        digest = hashlib.sha256(CA_BYTES).hexdigest()
        cases = [
            ("digest matches", responses(), digest, []),
            ("digest differs", responses(), "00", [f"identityCa: {CA_URL} hashes to {digest}, not 00"]),
            ("unreachable", lambda url: (_ for _ in ()).throw(OSError("refused")), digest, ["identityCa: refused"]),
        ]
        for name, fetch, sha256, expected in cases:
            with self.subTest(name):
                self.assertEqual(scan.scan_identity_ca({"url": CA_URL, "sha256": sha256}, fetch), expected)

    def test_scan_labels_every_environment(self) -> None:
        registries = [
            {
                "id": "example",
                "environments": {
                    "production": {"tl": TL, "identityCa": {"url": CA_URL, "sha256": "00"}},
                    "test": {"tl": TL},
                },
            }
        ]
        digest = hashlib.sha256(CA_BYTES).hexdigest()
        self.assertEqual(
            scan.scan(registries, responses()),
            {
                f"example/production {TL}": [f"identityCa: {CA_URL} hashes to {digest}, not 00"],
                f"example/test {TL}": [],
            },
        )


class PrintableTest(unittest.TestCase):
    def test_printable(self) -> None:
        cases = [
            ("plain text", "ok: example/production", "ok: example/production"),
            ("non-ASCII letters and the em dash", "— café", "— café"),
            ("escape sequence and carriage return", "\x1b[2K\rok", "\\x1b[2K\\rok"),
            ("newline", "one\ntwo", "one\\ntwo"),
            ("Unicode line separator", "one\u2028two", "one\\u2028two"),
        ]
        for name, text, expected in cases:
            with self.subTest(name):
                self.assertEqual(scan.printable(text), expected)


class MainTest(unittest.TestCase):
    def run_main(self, argv: list[str], fetch: scan.Fetch) -> tuple[int, str, str]:
        registries = [
            {"id": "example", "environments": {"production": {"tl": TL}}},
            {"id": "broken", "environments": {"production": {"tl": "https://tl.broken.example"}}},
            {"id": "hostile", "environments": {"production": {"tl": "https://tl.hostile.example"}}},
        ]
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory) / "known-registries.json"
            data.write_text(json.dumps({"registries": registries}), encoding="utf-8")
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = scan.main(argv, fetch, data)
        return code, out.getvalue(), err.getvalue()

    def test_main(self) -> None:
        failures = {"tl.broken.example": "refused", "tl.hostile.example": "\x1b[2K\rok: forged"}

        def fetch(url: str) -> bytes:
            host = urlsplit(url).hostname
            if host in failures:
                raise OSError(failures[host])
            return responses()(url)

        broken = "broken/production https://tl.broken.example"
        hostile = "hostile/production https://tl.hostile.example"
        cases = [
            ("named registry conforms", ["example"], 0, f"ok: example/production {TL}\n", ""),
            (
                "two registries, one failing",
                ["example", "broken"],
                1,
                f"ok: example/production {TL}\n",
                "".join(f"{broken}: {route}: refused\n" for route in ROUTES),
            ),
            (
                "no arguments scans every registry",
                [],
                1,
                f"ok: example/production {TL}\n",
                "".join(f"{broken}: {route}: refused\n" for route in ROUTES)
                + "".join(f"{hostile}: {route}: \\x1b[2K\\rok: forged\n" for route in ROUTES),
            ),
            ("registry not listed", ["nope", "example"], 2, "", "not listed: nope\n"),
        ]
        for name, argv, code, out, err in cases:
            with self.subTest(name):
                self.assertEqual(self.run_main(argv, fetch), (code, out, err))


class HttpsGetTest(unittest.TestCase):
    def opener(self, body: bytes) -> mock.MagicMock:
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value = body
        return opener

    def test_rejects_other_schemes(self) -> None:
        for url in ("http://tl.example.com/root-keys", "file:///etc/passwd"):
            with self.subTest(url), self.assertRaisesRegex(ValueError, "is not an https URL"):
                scan.https_get(url)

    def test_reads_a_bounded_body_without_following_redirects(self) -> None:
        opener = self.opener(b"body")
        with mock.patch("urllib.request.build_opener", return_value=opener) as build:
            self.assertEqual(scan.https_get(f"{TL}/root-keys"), b"body")
        build.assert_called_once_with(scan._NoRedirect)
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, f"{TL}/root-keys")
        self.assertEqual(opener.open.call_args.kwargs, {"timeout": scan.TIMEOUT_SECONDS})
        opener.open.return_value.__enter__.return_value.read.assert_called_once_with(scan.MAX_BYTES + 1)

    def test_rejects_an_oversized_body(self) -> None:
        opener = self.opener(bytes(scan.MAX_BYTES + 1))
        patched = mock.patch("urllib.request.build_opener", return_value=opener)
        with patched, self.assertRaisesRegex(ValueError, "response exceeds"):
            scan.https_get(f"{TL}/root-keys")

    def test_redirects_are_not_followed(self) -> None:
        self.assertIsNone(scan._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example"))


if __name__ == "__main__":
    unittest.main()
