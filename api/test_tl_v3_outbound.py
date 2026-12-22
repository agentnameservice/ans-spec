# SPDX-License-Identifier: Apache-2.0
"""V3 registration and lifecycle evidence for outbound-only callers."""

import json
import unittest
from pathlib import Path

from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "api/tl-response-schema-v3.json").read_text())
EVENT = Draft7Validator({"$ref": "#/definitions/Event", "definitions": SCHEMA["definitions"]})
EXAMPLE = ROOT / "spec/examples/outbound-only-v3.json"


class OutboundRegistrationTest(unittest.TestCase):
    def setUp(self):
        self.event = json.loads(EXAMPLE.read_text())["ingest"]["body"]
        self.evidence = self.event["attestations"]

    def test_outbound_snapshots_use_identity_certs_without_server_certs(self):
        self.assertNotIn("serverCerts", self.evidence)
        for kind in ("AGENT_REGISTERED", "AGENT_RENEWED", "AGENT_UPDATED", "AGENT_DEPRECATED"):
            with self.subTest(kind=kind):
                event = dict(self.event, eventType=kind, attestations=self.evidence.copy())
                if kind == "AGENT_RENEWED":
                    event["renewalStatus"] = "SUCCESS"
                EVENT.validate(event)
                event["attestations"]["serverCerts"] = []
                self.assertFalse(EVENT.is_valid(event))
                del event["attestations"]["serverCerts"]
                del event["attestations"]["identityCerts"]
                self.assertFalse(EVENT.is_valid(event))

    def test_no_legacy_fields_endpoint_metadata_or_http_challenge(self):
        server = {
            "type": "X509-DV-SERVER",
            "fingerprint": "SHA256:" + "a" * 64,
            "notAfter": self.event["expiresAt"],
        }
        identity = self.evidence["identityCerts"]
        for field, value in (
            ("identityCert", identity[0]),
            ("serverCert", server),
            ("validIdentityCerts", identity),
            ("validServerCerts", [server]),
            ("metadataHashes", {"A2A": server["fingerprint"]}),
            ("domainValidation", "ACME-HTTP-01"),
        ):
            with self.subTest(field=field):
                changed = {**self.evidence, field: value}
                self.assertFalse(EVENT.is_valid(dict(self.event, attestations=changed)))

    def test_badge_is_the_only_record(self):
        [badge] = self.evidence["dnsRecordsProvisioned"]
        discovery = {"type": "SVCB", "name": self.event["agent"]["host"], "data": "1 ."}
        txt = dict(badge, name="_ans." + self.event["agent"]["host"])
        for records in ([], [discovery], [badge, discovery], [txt], [dict(badge, dnssecVerified=True)]):
            with self.subTest(records=records):
                self.evidence["dnsRecordsProvisioned"] = records
                self.assertFalse(EVENT.is_valid(self.event))

    def test_last_binding_can_be_retired_and_replaced(self):
        bindings = self.evidence["identityCerts"]
        self.evidence["identityCerts"] = []
        self.assertFalse(EVENT.is_valid(self.event))
        self.event.update(eventType="AGENT_RENEWED", renewalStatus="SUCCESS")
        self.event["expiresAt"] = self.event["timestamp"]
        EVENT.validate(self.event)
        self.evidence["identityCerts"] = [dict(bindings[0], fingerprint="SHA256:" + "b" * 64)]
        self.event["expiresAt"] = bindings[0]["notAfter"]
        EVENT.validate(self.event)
        del self.evidence["domainValidation"]
        self.assertFalse(EVENT.is_valid(self.event))

    def test_revocation_needs_no_snapshot(self):
        self.event.update(
            eventType="AGENT_REVOKED",
            revokedAt=self.event["timestamp"],
            revocationReasonCode="CESSATION_OF_OPERATION",
        )
        del self.event["attestations"], self.event["expiresAt"]
        EVENT.validate(self.event)
