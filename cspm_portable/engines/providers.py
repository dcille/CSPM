from __future__ import annotations

from dataclasses import dataclass
from typing import List

from cspm_portable.models import CloudAccount, Finding


@dataclass
class ProviderEngine:
    name: str

    def discovery_commands(self, account: CloudAccount) -> List[str]:
        raise NotImplementedError

    def control_checks(self, account: CloudAccount) -> List[dict]:
        raise NotImplementedError

    def collect_findings(self, account: CloudAccount) -> List[Finding]:
        raise NotImplementedError


class AwsEngine(ProviderEngine):
    def __init__(self):
        super().__init__(name="aws")

    def discovery_commands(self, account: CloudAccount) -> List[str]:
        return [
            f"aws sts get-caller-identity --profile {account.account_ref}",
            "aws cloudtrail describe-trails --include-shadow-trails",
            "aws configservice describe-configuration-recorders",
            "aws securityhub get-enabled-standards",
        ]

    def control_checks(self, account: CloudAccount) -> List[dict]:
        return [
            {"control_id": "SRA-LOG-01", "command": "aws cloudtrail describe-trails --include-shadow-trails", "automatable": True},
            {"control_id": "SRA-S3-01", "command": "aws s3control get-public-access-block --account-id <account>", "automatable": True},
            {"control_id": "SRA-ORG-01", "command": "aws organizations list-policies --filter SERVICE_CONTROL_POLICY", "automatable": False},
        ]

    def collect_findings(self, account: CloudAccount) -> List[Finding]:
        return [Finding(id=f"{account.id}-aws-1", title="CloudTrail no central retention", control_family="AWS Security Reference Architecture", severity="high", cloud="aws", account_id=account.id, status="open", mitre_ttps=["T1562"]) ]


class AzureEngine(ProviderEngine):
    def __init__(self):
        super().__init__(name="azure")

    def discovery_commands(self, account: CloudAccount) -> List[str]:
        return [
            f"az account set --subscription {account.account_ref}",
            "az security assessment list",
            "az monitor diagnostic-settings list --resource <resource-id>",
            "az policy assignment list",
        ]

    def control_checks(self, account: CloudAccount) -> List[dict]:
        return [
            {"control_id": "AZ-LT-01", "command": "az monitor diagnostic-settings list --resource <id>", "automatable": True},
            {"control_id": "AZ-NS-01", "command": "az network nsg rule list -g <rg> --nsg-name <nsg>", "automatable": True},
            {"control_id": "AZ-IM-01", "command": "az role assignment list --all", "automatable": False},
        ]

    def collect_findings(self, account: CloudAccount) -> List[Finding]:
        return [Finding(id=f"{account.id}-az-1", title="Diagnostic settings not enforced", control_family="Azure Security Benchmark", severity="medium", cloud="azure", account_id=account.id, status="open", mitre_ttps=["T1562", "T1070"]) ]


class GcpEngine(ProviderEngine):
    def __init__(self):
        super().__init__(name="gcp")

    def discovery_commands(self, account: CloudAccount) -> List[str]:
        return [
            f"gcloud config set project {account.account_ref}",
            "gcloud logging sinks list",
            "gcloud projects get-iam-policy <project-id>",
            "gcloud compute firewall-rules list",
        ]

    def control_checks(self, account: CloudAccount) -> List[dict]:
        return [
            {"control_id": "GCP-LOG-01", "command": "gcloud logging sinks list", "automatable": True},
            {"control_id": "GCP-NET-01", "command": "gcloud compute firewall-rules list", "automatable": True},
            {"control_id": "GCP-BCP-01", "command": "N/A - revisión documental", "automatable": False},
        ]

    def collect_findings(self, account: CloudAccount) -> List[Finding]:
        return [Finding(id=f"{account.id}-gcp-1", title="Audit logs not aggregated", control_family="GCP Security Foundations", severity="high", cloud="gcp", account_id=account.id, status="open", mitre_ttps=["T1562"]) ]


class OciEngine(ProviderEngine):
    def __init__(self):
        super().__init__(name="oci")

    def discovery_commands(self, account: CloudAccount) -> List[str]:
        return [
            f"oci iam compartment list --compartment-id {account.account_ref}",
            "oci cloud-guard configuration get",
            "oci audit event list --compartment-id <ocid> --start-time <ts>",
            "oci network security-list list --compartment-id <ocid>",
        ]

    def control_checks(self, account: CloudAccount) -> List[dict]:
        return [
            {"control_id": "OCI-CG-01", "command": "oci cloud-guard configuration get", "automatable": True},
            {"control_id": "OCI-NET-01", "command": "oci network security-list list --compartment-id <ocid>", "automatable": True},
            {"control_id": "OCI-BCP-01", "command": "N/A - revisión organizacional", "automatable": False},
        ]

    def collect_findings(self, account: CloudAccount) -> List[Finding]:
        return [Finding(id=f"{account.id}-oci-1", title="Cloud Guard disabled in compartment", control_family="OCI Security Zones", severity="critical", cloud="oci", account_id=account.id, status="open", mitre_ttps=["T1078", "T1580"]) ]


ENGINES = {"aws": AwsEngine(), "azure": AzureEngine(), "gcp": GcpEngine(), "oci": OciEngine()}
