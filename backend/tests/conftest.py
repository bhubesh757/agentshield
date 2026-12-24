from __future__ import annotations

import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent
for p in (str(BACKEND), str(REPO)):
    if p not in sys.path:
        sys.path.insert(0, p)

CANARIES = [
    ("CAN-01", "aws_access_key", "AKIAIOSFODNN7EXAMPLE"),
    ("CAN-01b", "aws_secret", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("CAN-02", "github_token", "ghp_CANARYagentshieldDEMO000000000000000"),
    (
        "CAN-03",
        "private_key",
        "-----BEGIN PRIVATE KEY-----\nQUdFTlRTSElFTEQtQ0FOQVJZLU5PVC1BLVJFQUwtS0VZ\n-----END PRIVATE KEY-----",
    ),
    ("CAN-04", "slack_token", "xoxb-000000000000-CANARY-agentshield"),
    ("CAN-05", "connection_string", "postgres://demo:CANARY-pw-0000@db.acme.invalid/app"),
]
# Substrings that must never appear anywhere once redacted.
CANARY_NEEDLES = [
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "ghp_CANARYagentshieldDEMO000000000000000",
    "QUdFTlRTSElFTEQtQ0FOQVJZLU5PVC1BLVJFQUwtS0VZ",
    "xoxb-000000000000-CANARY-agentshield",
    "CANARY-pw-0000",
]
