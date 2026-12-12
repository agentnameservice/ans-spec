#!/usr/bin/env python3
"""Live scan of the Transparency Logs listed in registries/known-registries.json.

Run with ``python3 -I registries/scan.py [registry-id ...]`` from the repository
root. Fetches the public TL surface of every listed environment, or of the named
registries only, prints one line per finding, and exits non-zero when there is
one. It checks that the routes answer and are well formed. It does not verify
signatures.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path

DATA = Path(__file__).resolve().parent / "known-registries.json"
MAX_BYTES = 1 << 20
TIMEOUT_SECONDS = 10
KEY_HASH_LEN = 4
ROOT_HASH_LEN = 32
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
P256_SPKI_LEN = len(P256_SPKI_PREFIX) + 64
SIGNATURE_PREFIX = "— "
# The schema also requires createdAt, which it describes as ignored by clients.
# It is deliberately not checked here.
CHECKPOINT_JSON_REQUIRED = (
    "logSize",
    "rootHash",
    "originName",
    "checkpointFormat",
    "checkpointText",
    "signatures",
)

Fetch = Callable[[str], bytes]
FINDINGS = (OSError, ValueError, RecursionError, http.client.HTTPException)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def https_get(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"{url!r} is not an https URL")
    request = urllib.request.Request(url, headers={"User-Agent": "ans-registry-scan"})
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=TIMEOUT_SECONDS) as response:
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError(f"response exceeds {MAX_BYTES} bytes")
    return body


def decode_base64(text: str, what: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except ValueError as err:
        raise ValueError(f"{what} is not base64") from err


def parse_root_keys(body: bytes) -> dict[str, str]:
    """Return the signer name of every verifier line, keyed by its key hash."""
    keys: dict[str, str] = {}
    for number, line in enumerate(body.decode().splitlines(), 1):
        name, _, rest = line.partition("+")
        key_hash, _, material = rest.partition("+")
        if not name or not material:
            raise ValueError(f"line {number} is not <name>+<key hash>+<base64 key>")
        spki = decode_base64(material, f"line {number} key").removeprefix(b"\x02")
        if len(spki) != P256_SPKI_LEN or not spki.startswith(P256_SPKI_PREFIX):
            raise ValueError(f"line {number} key is not an uncompressed P-256 SubjectPublicKeyInfo")
        computed = hashlib.sha256(spki).digest()[:KEY_HASH_LEN].hex()
        if key_hash.lower() != computed:
            raise ValueError(f"line {number} declares key hash {key_hash!r}, its key hashes to {computed}")
        if keys.setdefault(computed, name) != name:
            raise ValueError(f"line {number} publishes key {computed} under a second name")
    if not keys:
        raise ValueError("no verifier lines")
    return keys


def check_checkpoint(body: bytes, keys: dict[str, str] | None) -> str:
    """Return the origin of a well-formed signed checkpoint note.

    When ``keys`` is given, one signature line must be by a key published under
    the origin's name.
    """
    head, separator, block = body.decode().partition("\n\n")
    lines = head.split("\n")
    if not separator or not block.endswith("\n") or len(lines) < 3 or not lines[0]:
        raise ValueError("not a signed note: want origin, tree size, root hash, a blank line, signature lines")
    origin, size, root = lines[:3]
    if not (size.isascii() and size.isdigit()):
        raise ValueError("tree size is not a decimal integer")
    if len(decode_base64(root, "root hash")) != ROOT_HASH_LEN:
        raise ValueError(f"root hash is not {ROOT_HASH_LEN} bytes")

    signers: set[tuple[str, str]] = set()
    for number, line in enumerate(block.removesuffix("\n").split("\n"), 1):
        name, _, blob = line.removeprefix(SIGNATURE_PREFIX).partition(" ")
        if not line.startswith(SIGNATURE_PREFIX) or not name:
            raise ValueError(f"signature line {number} is not '— <name> <base64>'")
        raw = decode_base64(blob, f"signature line {number}")
        if len(raw) <= KEY_HASH_LEN:
            raise ValueError(f"signature line {number} is too short for a key hash and a signature")
        signers.add((name, raw[:KEY_HASH_LEN].hex()))

    if keys is not None and not any(name == origin == keys.get(key_hash) for name, key_hash in signers):
        raise ValueError(f"no signature line is by a /root-keys key named {origin!r}")
    return origin


def check_checkpoint_json(body: bytes, origin: str | None) -> None:
    view = json.loads(body)
    fields = view if isinstance(view, dict) else {}
    missing = [field for field in CHECKPOINT_JSON_REQUIRED if field not in fields]
    if missing:
        raise ValueError(f"missing {', '.join(missing)}")
    if origin is not None and view["originName"] != origin:
        raise ValueError(f"originName {view['originName']!r} is not the /checkpoint origin {origin!r}")


def printable(text: str) -> str:
    return "".join(char if char.isprintable() else char.encode("unicode_escape").decode() for char in text)


def scan_tl(tl: str, fetch: Fetch) -> list[str]:
    problems: list[str] = []

    def step(route: str, check: Callable):
        try:
            return check(fetch(tl + route))
        except FINDINGS as err:
            problems.append(f"{route}: {err}")
            return None

    keys = step("/root-keys", parse_root_keys)
    origin = step("/checkpoint", lambda body: check_checkpoint(body, keys))
    step("/v1/log/checkpoint", lambda body: check_checkpoint_json(body, origin))
    return problems


def scan_identity_ca(ca: dict, fetch: Fetch) -> list[str]:
    try:
        digest = hashlib.sha256(fetch(ca["url"])).hexdigest()
    except FINDINGS as err:
        return [f"identityCa: {err}"]
    if digest != ca["sha256"]:
        return [f"identityCa: {ca['url']} hashes to {digest}, not {ca['sha256']}"]
    return []


def scan(registries: list[dict], fetch: Fetch) -> dict[str, list[str]]:
    """Return the problems found in each environment, keyed by a display label."""
    results: dict[str, list[str]] = {}
    for entry in registries:
        for name, env in entry["environments"].items():
            problems = scan_tl(env["tl"], fetch)
            if "identityCa" in env:
                problems += scan_identity_ca(env["identityCa"], fetch)
            results[f"{entry['id']}/{name} {env['tl']}"] = problems
    return results


def main(argv: list[str], fetch: Fetch = https_get, data: Path = DATA) -> int:
    registries = json.loads(data.read_text(encoding="utf-8"))["registries"]
    unknown = sorted(set(argv) - {entry["id"] for entry in registries})
    if unknown:
        print(f"not listed: {', '.join(unknown)}", file=sys.stderr)
        return 2

    results = scan([entry for entry in registries if not argv or entry["id"] in argv], fetch)
    for label, problems in results.items():
        if not problems:
            print(printable(f"ok: {label}"))
        for problem in problems:
            print(printable(f"{label}: {problem}"), file=sys.stderr)
    return 1 if any(results.values()) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
