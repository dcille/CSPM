from __future__ import annotations

from dataclasses import dataclass
from typing import List


@dataclass
class KillChainStep:
    stage: str
    ttp: str
    command: str
    blocked_by: str
    can_advance: bool


def simulate_kill_chain(uncovered_ttps: List[str]) -> List[KillChainStep]:
    chain = [
        ("Reconnaissance", "T1580", "aws ec2 describe-instances", "Asset inventory hardening"),
        ("Initial Access", "T1078", "az login --service-principal", "Strong IAM posture"),
        ("Discovery", "T1087", "gcloud projects get-iam-policy", "Centralized identity monitoring"),
        ("Defense Evasion", "T1562", "aws cloudtrail stop-logging", "Immutable logging"),
        ("Collection", "T1530", "oci os object list", "Data exfiltration monitoring"),
    ]
    out = []
    advance = True
    for stage, ttp, cmd, control in chain:
        can_advance = advance and (ttp in uncovered_ttps)
        if not can_advance:
            advance = False
        out.append(KillChainStep(stage=stage, ttp=ttp, command=cmd, blocked_by=control, can_advance=can_advance))
    return out
