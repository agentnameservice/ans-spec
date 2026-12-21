"""Run with python -m unittest discover -s api (requires jsonschema)."""

import json
import unittest
from pathlib import Path

from jsonschema import Draft7Validator

API = Path(__file__).resolve().parent
SCHEMA = json.loads((API / "tl-response-schema-v3.json").read_text())
EVENT = Draft7Validator({"$ref": "#/definitions/Event", "definitions": SCHEMA["definitions"]})

# A signed V1 validIdentityCerts entry from the GoDaddy public log, carried into V3.
# https://transparency.ans.godaddy.com/v1/agents/9d971c90-e1eb-4922-8c2d-84bfc388dafb
LEGACY_IDENTITY = {
    "type": "X509-DV-CLIENT",
    "fingerprint": "SHA256:ab7a6df0549ea6ad47801eb67c4cba7ce6858c16eae6bca846b8e96b45ec34d4",
    "notAfter": "2027-10-14T18:58:15.000000Z",
}


class V3RenewalTest(unittest.TestCase):
    def setUp(self):
        self.event = {
            "eventType": "AGENT_RENEWED",
            "renewalStatus": "SUCCESS",
            "raId": "example-ra",
            "ansId": "550e8400-e29b-41d4-a716-446655440000",
            "ansName": "ans://v1.0.0.agent.example.com",
            "agent": {"host": "agent.example.com", "version": "1.0.0"},
            "issuedAt": "2026-10-15T00:00:00Z",
            "timestamp": "2026-12-01T00:00:00Z",
            "expiresAt": "2027-03-28T18:28:45Z",
            "attestations": {
                "domainValidation": "ACME-DNS-01",
                "dnsRecordsProvisioned": [],
                "identityCerts": [LEGACY_IDENTITY.copy()],
                "serverCerts": [{
                    "type": "X509-DV-SERVER",
                    "fingerprint": "SHA256:" + "b" * 64,
                    "notAfter": "2027-03-28T18:28:45Z",
                }],
            },
        }

    def test_success_carries_forward_existing_identity(self):
        EVENT.validate(self.event)

    def test_runtime_identifier_is_required(self):
        self.event["raId"] = ""
        self.assertFalse(EVENT.is_valid(self.event))

    def test_v3_renewal_omits_operator_managed_tlsa(self):
        self.event["attestations"]["dnsRecordsProvisioned"] = [{
            "name": "_443._tcp.agent.example.com",
            "type": "TLSA",
            "data": "3 0 1 " + "b" * 64,
        }]
        self.assertFalse(EVENT.is_valid(self.event))

    def test_new_renewal_requires_explicit_success(self):
        self.event["attestations"]["identityCerts"] = []
        EVENT.validate(self.event)
        del self.event["renewalStatus"]
        self.assertFalse(EVENT.is_valid(self.event))
        for status in ("FAILED", "PENDING"):
            with self.subTest(status=status):
                self.event["renewalStatus"] = status
                self.assertFalse(EVENT.is_valid(self.event))

    def test_retire_only_identity_without_recorded_method(self):
        attestations = self.event["attestations"]
        del attestations["domainValidation"]
        attestations["identityCerts"] = []
        EVENT.validate(self.event)

    def test_retirement_cannot_empty_the_server_list(self):
        attestations = self.event["attestations"]
        del attestations["domainValidation"]
        attestations["serverCerts"] = []
        self.event["expiresAt"] = self.event["timestamp"]
        self.assertFalse(EVENT.is_valid(self.event))

    def test_identity_renewal_keeps_expired_server_evidence(self):
        evidence = self.event["attestations"]
        server = evidence["serverCerts"][0]
        server["notAfter"] = "2026-11-01T00:00:00Z"
        self.event["expiresAt"] = server["notAfter"]
        EVENT.validate(self.event)
        del evidence["serverCerts"]
        self.assertFalse(EVENT.is_valid(self.event))

    def test_retirement_with_an_unknown_method_value(self):
        attestations = self.event["attestations"]
        attestations["identityCerts"] = []
        attestations["domainValidation"] = "unknown"
        self.assertFalse(EVENT.is_valid(self.event))

    def test_method_still_required_for_registration_update_and_deprecation(self):
        del self.event["attestations"]["domainValidation"]
        del self.event["renewalStatus"]
        self.event["attestations"]["identityCerts"] = []
        for event_type in ("AGENT_REGISTERED", "AGENT_UPDATED", "AGENT_DEPRECATED"):
            with self.subTest(event_type=event_type):
                self.event["eventType"] = event_type
                self.assertFalse(EVENT.is_valid(self.event))
