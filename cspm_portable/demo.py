from __future__ import annotations

from datetime import datetime


def demo_client_payload() -> dict:
    return {
        "id": "demo-client",
        "name": "Demo Corp",
        "company_name": "Demo Corp",
        "auditors": ["Ana Demo", "Luis Demo"],
        "demo_mode": True,
        "created_at": datetime.utcnow().isoformat(),
    }


def demo_accounts_payload(client_id: str) -> list[dict]:
    return [
        {"id": "aws-demo", "client_id": client_id, "cloud": "aws", "name": "AWS Production", "account_ref": "111111111111", "enabled": True},
        {"id": "az-demo", "client_id": client_id, "cloud": "azure", "name": "Azure Subscription", "account_ref": "00000000-0000-0000-0000-000000000000", "enabled": True},
        {"id": "gcp-demo", "client_id": client_id, "cloud": "gcp", "name": "GCP Project", "account_ref": "demo-project", "enabled": True},
        {"id": "oci-demo", "client_id": client_id, "cloud": "oci", "name": "OCI Tenancy", "account_ref": "ocid1.tenancy.oc1..demo", "enabled": True},
        {"id": "m365-demo", "client_id": client_id, "cloud": "m365", "name": "Microsoft 365 Tenant", "account_ref": "contoso.onmicrosoft.com", "enabled": True},
        {"id": "sn-demo", "client_id": client_id, "cloud": "servicenow", "name": "ServiceNow Prod", "account_ref": "contoso-prod", "enabled": True},
        {"id": "sf-demo", "client_id": client_id, "cloud": "salesforce", "name": "Salesforce Enterprise", "account_ref": "contoso-sales", "enabled": True},
        {"id": "snow-demo", "client_id": client_id, "cloud": "snowflake", "name": "Snowflake Account", "account_ref": "contoso-account", "enabled": True},
    ]
