from __future__ import annotations

from collections import Counter
from datetime import datetime

from cspm_portable.models import Client


def executive_report(client: Client) -> str:
    sev = Counter(f.severity for f in client.findings)
    return f"""# Executive Report - {client.name}

Date: {datetime.utcnow().isoformat()} UTC

## Summary
- Total accounts: {len(client.accounts)}
- Open findings: {len([f for f in client.findings if f.status == 'open'])}
- Critical: {sev.get('critical', 0)} / High: {sev.get('high', 0)} / Medium: {sev.get('medium', 0)}

## Strategic Recommendations
1. Enforce central audit logging across all cloud providers.
2. Apply least privilege and periodic key rotation.
3. Track MITRE ATT&CK Cloud techniques and prioritize gaps that enable kill-chain progression.
"""


def technical_report(client: Client) -> str:
    rows = "\n".join(
        f"- [{f.cloud}] {f.title} | severity={f.severity} | control={f.control_family} | ttps={','.join(f.mitre_ttps)}"
        for f in client.findings
    )
    return f"""# Technical Report - {client.name}

Date: {datetime.utcnow().isoformat()} UTC

## Findings Detail
{rows or '- No findings'}

## Account Inventory
""" + "\n".join(f"- {a.cloud}:{a.name} ({'enabled' if a.enabled else 'disabled'})" for a in client.accounts)
