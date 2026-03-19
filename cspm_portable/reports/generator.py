from __future__ import annotations

from collections import Counter
from datetime import datetime

from cspm_portable.engines.providers import PROVIDER_PROFILES
from cspm_portable.models import Client


def executive_report(client: Client) -> str:
    sev = Counter(f.severity for f in client.findings)
    providers = Counter(PROVIDER_PROFILES.get(a.cloud, PROVIDER_PROFILES["aws"]).provider_type for a in client.accounts)
    cloud_accounts = providers.get("cloud", 0)
    saas_accounts = providers.get("saas", 0)
    return f"""# Executive Report - {client.name}

Date: {datetime.utcnow().isoformat()} UTC

## Summary
- Total accounts: {len(client.accounts)}
- Cloud accounts: {cloud_accounts}
- SaaS tenants: {saas_accounts}
- Open findings: {len([f for f in client.findings if f.status == 'open'])}
- Critical: {sev.get('critical', 0)} / High: {sev.get('high', 0)} / Medium: {sev.get('medium', 0)}

## Strategic Recommendations
1. Consolidate immutable audit logging across cloud and SaaS providers.
2. Enforce strong identity controls for privileged access, including MFA and periodic entitlement reviews.
3. Prioritize findings mapped to MITRE ATT&CK Cloud techniques that enable kill-chain progression or external data sharing.
"""


def technical_report(client: Client) -> str:
    rows = "\n".join(
        f"- [{f.cloud}] {f.title} | severity={f.severity} | control={f.control_family} | ttps={','.join(f.mitre_ttps)}"
        for f in client.findings
    )
    account_rows = "\n".join(
        f"- {a.cloud}:{a.name} ({'enabled' if a.enabled else 'disabled'})"
        for a in client.accounts
    )
    return f"""# Technical Report - {client.name}

Date: {datetime.utcnow().isoformat()} UTC

## Findings Detail
{rows or '- No findings'}

## Account Inventory
{account_rows}
"""
