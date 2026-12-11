"""Tests for registries/validate.py.

Run with ``python3 -I -m unittest discover -s registries`` from the repository root.
"""

from __future__ import annotations

import unittest

import validate

EXAMPLE = {
    "id": "example",
    "operator": "Example",
    "environments": {
        "production": {"ra": "https://ra.example.com", "tl": "https://tl.example.com"},
    },
}


def registry(rid: str, **production: str) -> dict:
    return {"id": rid, "operator": rid.title(), "environments": {"production": production}}


class CheckTest(unittest.TestCase):
    def test_check(self) -> None:
        cases = [
            (
                "ra and tl distinct",
                registry("other", ra="https://ra.other.example", tl="https://tl.other.example"),
                [],
            ),
            ("ra omitted", registry("other", tl="https://tl.other.example"), []),
            (
                "ra omitted, tl duplicates another registry",
                registry("other", tl="https://TL.example.com"),
                ["other/production: tl https://tl.example.com already listed by example/production"],
            ),
            (
                "ra duplicates another registry",
                registry("other", ra="https://ra.example.com", tl="https://tl.other.example"),
                ["other/production: ra https://ra.example.com already listed by example/production"],
            ),
            (
                "duplicate id",
                registry("example", tl="https://tl.other.example"),
                ["example: duplicate id"],
            ),
        ]
        for name, second, expected in cases:
            with self.subTest(name):
                self.assertEqual(validate.check([EXAMPLE, second]), expected)


class IdentityCaTest(unittest.TestCase):
    def test_check_identity_ca(self) -> None:
        raw = validate.REPO_RAW
        cases = [
            ("published elsewhere", "https://tl.other.example/ca.pem", []),
            (
                "wrong ref",
                f"{raw}v1/pki/prod/ca-bundle.pem",
                [f"x: identityCa.url {raw}v1/pki/prod/ca-bundle.pem uses ref 'v1'; bundles in this repository must use 'main'"],
            ),
            (
                "escapes checkout",
                f"{raw}main/../../etc/passwd",
                [f"x: identityCa.url {raw}main/../../etc/passwd path '../../etc/passwd' resolves outside the checkout"],
            ),
            (
                "missing file",
                f"{raw}main/pki/nope.pem",
                [f"x: identityCa.url names {raw}main/pki/nope.pem, which is not a file in this repository"],
            ),
        ]
        for name, url, expected in cases:
            with self.subTest(name):
                ca = {"url": url, "sha256": "00"}
                self.assertEqual(validate.check_identity_ca("x", ca), expected)


if __name__ == "__main__":
    unittest.main()
