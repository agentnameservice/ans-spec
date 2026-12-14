"""Validate registration updates against the V3 event schema."""

import json
import unittest
from pathlib import Path

from jsonschema import Draft7Validator

API = Path(__file__).resolve().parent
SCHEMA = json.loads((API / "tl-response-schema-v3.json").read_text())
EVENT = Draft7Validator({"$ref": "#/definitions/Event", "definitions": SCHEMA["definitions"]})
VECTOR = API.parent / "spec" / "examples" / "registration-update-v3.json"


class V3UpdateTest(unittest.TestCase):
    def setUp(self):
        self.event = json.loads(VECTOR.read_text())["ingest"]["body"]

    def test_update_preserves_registration_and_credentials(self):
        EVENT.validate(self.event)
        self.event["ansName"] = "ans://" + self.event["agent"]["host"]
        del self.event["agent"]["version"]
        self.event["attestations"]["identityCerts"] = [{
            "type": "X509-EXTERNAL",
            "fingerprint": "SHA256:" + "ab" * 32,
            "notAfter": self.event["expiresAt"],
            "issuerRevocationStatus": "good",
            "sharedKey": False,
        }]
        EVENT.validate(self.event)

    def test_update_requires_a_complete_snapshot(self):
        fields = self.event["attestations"]
        for key in ("domainValidation", "serverCerts", "identityCerts", "endpointMetadata"):
            with self.subTest(missing=key):
                partial = {k: v for k, v in fields.items() if k != key}
                self.assertFalse(EVENT.is_valid({**self.event, "attestations": partial}))

    def test_endpoint_snapshots_require_the_profile_on_each_event(self):
        del self.event["agent"]["name"]
        for event_type in ("AGENT_REGISTERED", "AGENT_UPDATED", "AGENT_RENEWED", "AGENT_DEPRECATED"):
            with self.subTest(event_type=event_type):
                event = {**self.event, "eventType": event_type}
                if event_type == "AGENT_RENEWED":
                    event["renewalStatus"] = "SUCCESS"
                self.assertFalse(EVENT.is_valid(event))

    def test_endpoint_commitments(self):
        fields = self.event["attestations"]
        first, second = fields["endpointMetadata"]
        digest = first["metaDataHashes"][0]
        no_url = {k: v for k, v in first.items() if k != "metaDataUrl"}
        cases = [
            ("same protocol", [first, second], True),
            ("no metadata", [{**no_url, "metaDataHashes": []}], True),
            ("digest without location", [no_url], False),
            ("duplicate digest", [{**first, "metaDataHashes": [digest, digest]}], False),
            ("duplicate record", [first, first], False),
            ("empty replacement", [], False),
        ]
        for name, endpoints, expected in cases:
            with self.subTest(name=name):
                fields["endpointMetadata"] = endpoints
                self.assertEqual(EVENT.is_valid(self.event), expected)
