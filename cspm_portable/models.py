from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Dict, List


@dataclass
class AuditorProfile:
    company_name: str
    auditors: List[str]
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class CloudAccount:
    id: str
    cloud: str
    name: str
    account_ref: str
    enabled: bool = True
    metadata: Dict[str, str] = field(default_factory=dict)


@dataclass
class Finding:
    id: str
    title: str
    control_family: str
    severity: str
    cloud: str
    account_id: str
    status: str
    mitre_ttps: List[str] = field(default_factory=list)


@dataclass
class Client:
    id: str
    name: str
    profile: AuditorProfile
    demo_mode: bool = False
    accounts: List[CloudAccount] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(payload: dict) -> "Client":
        profile = AuditorProfile(**payload["profile"])
        accounts = [CloudAccount(**a) for a in payload.get("accounts", [])]
        findings = [Finding(**f) for f in payload.get("findings", [])]
        return Client(
            id=payload["id"],
            name=payload["name"],
            profile=profile,
            demo_mode=payload.get("demo_mode", False),
            accounts=accounts,
            findings=findings,
        )
