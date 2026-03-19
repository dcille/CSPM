from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

from cspm_portable.models import CloudAccount, Finding


@dataclass
class ProviderProfile:
    key: str
    label: str
    provider_type: str
    framework: str
    summary: str


@dataclass
class ProviderEngine:
    name: str
    profile: ProviderProfile
    _discovery_commands: List[str] = field(default_factory=list)
    _control_checks: List[dict] = field(default_factory=list)
    _findings: List[dict] = field(default_factory=list)

    def discovery_commands(self, account: CloudAccount) -> List[str]:
        return [cmd.format(account_ref=account.account_ref, account_id=account.id) for cmd in self._discovery_commands]

    def control_checks(self, account: CloudAccount) -> List[dict]:
        return [
            {
                **check,
                "command": check["command"].format(account_ref=account.account_ref, account_id=account.id),
            }
            for check in self._control_checks
        ]

    def collect_findings(self, account: CloudAccount) -> List[Finding]:
        findings: List[Finding] = []
        for index, finding in enumerate(self._findings, start=1):
            findings.append(
                Finding(
                    id=f"{account.id}-{self.name}-{index}",
                    title=finding["title"],
                    control_family=finding["control_family"],
                    severity=finding["severity"],
                    cloud=self.name,
                    account_id=account.id,
                    status="open",
                    mitre_ttps=finding.get("mitre_ttps", []),
                )
            )
        return findings


PROVIDER_PROFILES: Dict[str, ProviderProfile] = {
    "aws": ProviderProfile(
        key="aws",
        label="AWS",
        provider_type="cloud",
        framework="AWS Security Reference Architecture",
        summary="Cobertura base multi-cuenta inspirada en Prowler para postura, logging, identidad y datos.",
    ),
    "azure": ProviderProfile(
        key="azure",
        label="Azure",
        provider_type="cloud",
        framework="Azure Security Benchmark",
        summary="Evaluaciones de identidad, red, posture y monitoreo inspiradas en baselines multi-cloud de Prowler.",
    ),
    "gcp": ProviderProfile(
        key="gcp",
        label="GCP",
        provider_type="cloud",
        framework="GCP Security Foundations",
        summary="Checks de IAM, logging, red y cifrado basados en prácticas de posture multi-cloud.",
    ),
    "oci": ProviderProfile(
        key="oci",
        label="OCI",
        provider_type="cloud",
        framework="OCI Security Zones",
        summary="Controles de Cloud Guard, auditoría y redes para ampliar la cobertura de tenancy y compartments.",
    ),
    "m365": ProviderProfile(
        key="m365",
        label="Microsoft 365",
        provider_type="saas",
        framework="Portable SaaS Baseline",
        summary="SSPM inspirado en ElectricEye con foco en MFA, auditoría y sharing en M365/Entra.",
    ),
    "servicenow": ProviderProfile(
        key="servicenow",
        label="ServiceNow",
        provider_type="saas",
        framework="Portable SaaS Baseline",
        summary="SSPM para ServiceNow con hardening de administradores, logging y acceso externo.",
    ),
    "salesforce": ProviderProfile(
        key="salesforce",
        label="Salesforce",
        provider_type="saas",
        framework="Portable SaaS Baseline",
        summary="SSPM para Salesforce con session security, admin hygiene y controles de integración.",
    ),
    "snowflake": ProviderProfile(
        key="snowflake",
        label="Snowflake",
        provider_type="saas",
        framework="Portable SaaS Baseline",
        summary="SSPM para Snowflake con MFA, network policies, data sharing y auditoría.",
    ),
}


ENGINES: Dict[str, ProviderEngine] = {
    "aws": ProviderEngine(
        name="aws",
        profile=PROVIDER_PROFILES["aws"],
        _discovery_commands=[
            "aws sts get-caller-identity --profile {account_ref}",
            "aws cloudtrail describe-trails --include-shadow-trails",
            "aws configservice describe-configuration-recorders",
            "aws securityhub get-enabled-standards",
            "aws iam generate-credential-report",
        ],
        _control_checks=[
            {"control_id": "SRA-LOG-01", "command": "aws cloudtrail describe-trails --include-shadow-trails", "automatable": True},
            {"control_id": "SRA-S3-01", "command": "aws s3control get-public-access-block --account-id {account_ref}", "automatable": True},
            {"control_id": "SRA-IAM-02", "command": "aws iam get-account-summary", "automatable": True},
            {"control_id": "PPB-AWS-01", "command": "aws accessanalyzer list-analyzers", "automatable": True},
        ],
        _findings=[
            {"title": "CloudTrail no centraliza retención ni validación de logs", "control_family": "AWS Security Reference Architecture", "severity": "high", "mitre_ttps": ["T1562"]},
            {"title": "IAM Access Analyzer no está habilitado en todas las regiones críticas", "control_family": "Portable Provider Baseline", "severity": "medium", "mitre_ttps": ["T1087", "T1580"]},
        ],
    ),
    "azure": ProviderEngine(
        name="azure",
        profile=PROVIDER_PROFILES["azure"],
        _discovery_commands=[
            "az account set --subscription {account_ref}",
            "az security assessment list",
            "az monitor diagnostic-settings list --resource <resource-id>",
            "az policy assignment list",
            "az role assignment list --all",
        ],
        _control_checks=[
            {"control_id": "AZ-LT-01", "command": "az monitor diagnostic-settings list --resource <id>", "automatable": True},
            {"control_id": "AZ-NS-01", "command": "az network nsg rule list -g <rg> --nsg-name <nsg>", "automatable": True},
            {"control_id": "AZ-PV-01", "command": "az security pricing list", "automatable": True},
            {"control_id": "PPB-AZ-01", "command": "az monitor activity-log alert list", "automatable": True},
        ],
        _findings=[
            {"title": "Diagnostic settings no están forzados en recursos críticos", "control_family": "Azure Security Benchmark", "severity": "medium", "mitre_ttps": ["T1562", "T1070"]},
            {"title": "Alertas de Activity Log incompletas para cambios administrativos", "control_family": "Portable Provider Baseline", "severity": "medium", "mitre_ttps": ["T1098"]},
        ],
    ),
    "gcp": ProviderEngine(
        name="gcp",
        profile=PROVIDER_PROFILES["gcp"],
        _discovery_commands=[
            "gcloud config set project {account_ref}",
            "gcloud logging sinks list",
            "gcloud projects get-iam-policy {account_ref}",
            "gcloud compute firewall-rules list",
            "gcloud access-context-manager policies list",
        ],
        _control_checks=[
            {"control_id": "GCP-LOG-01", "command": "gcloud logging sinks list", "automatable": True},
            {"control_id": "GCP-NET-01", "command": "gcloud compute firewall-rules list", "automatable": True},
            {"control_id": "GCP-IAM-01", "command": "gcloud projects get-iam-policy {account_ref}", "automatable": True},
            {"control_id": "PPB-GCP-01", "command": "gcloud access-context-manager perimeters list --policy=<policy-id>", "automatable": False},
        ],
        _findings=[
            {"title": "Audit logs no se agregan a sinks centrales", "control_family": "GCP Security Foundations", "severity": "high", "mitre_ttps": ["T1562"]},
            {"title": "Perímetros de VPC Service Controls incompletos para proyectos sensibles", "control_family": "Portable Provider Baseline", "severity": "medium", "mitre_ttps": ["T1530", "T1041"]},
        ],
    ),
    "oci": ProviderEngine(
        name="oci",
        profile=PROVIDER_PROFILES["oci"],
        _discovery_commands=[
            "oci iam compartment list --compartment-id {account_ref}",
            "oci cloud-guard configuration get",
            "oci audit event list --compartment-id {account_ref} --start-time <ts>",
            "oci network security-list list --compartment-id {account_ref}",
            "oci iam domain list --compartment-id {account_ref}",
        ],
        _control_checks=[
            {"control_id": "OCI-CG-01", "command": "oci cloud-guard configuration get", "automatable": True},
            {"control_id": "OCI-NET-01", "command": "oci network security-list list --compartment-id {account_ref}", "automatable": True},
            {"control_id": "OCI-IAM-02", "command": "oci iam policy list --compartment-id {account_ref}", "automatable": True},
            {"control_id": "PPB-OCI-01", "command": "oci logging log-group list --compartment-id {account_ref}", "automatable": True},
        ],
        _findings=[
            {"title": "Cloud Guard deshabilitado en compartments sensibles", "control_family": "OCI Security Zones", "severity": "critical", "mitre_ttps": ["T1078", "T1580"]},
            {"title": "Logging centralizado incompleto para tenancy y servicios críticos", "control_family": "Portable Provider Baseline", "severity": "high", "mitre_ttps": ["T1562"]},
        ],
    ),
    "m365": ProviderEngine(
        name="m365",
        profile=PROVIDER_PROFILES["m365"],
        _discovery_commands=[
            "az login --tenant {account_ref}",
            "az rest --method get --url https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy",
            "az rest --method get --url https://graph.microsoft.com/v1.0/auditLogs/directoryAudits",
            "az rest --method get --url https://graph.microsoft.com/v1.0/policies/authorizationPolicy",
        ],
        _control_checks=[
            {"control_id": "SaaS-M365-01", "command": "az rest --method get --url https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy", "automatable": True},
            {"control_id": "SaaS-M365-02", "command": "az rest --method get --url https://graph.microsoft.com/v1.0/policies/authorizationPolicy", "automatable": True},
            {"control_id": "SaaS-M365-03", "command": "az rest --method get --url https://graph.microsoft.com/v1.0/security/alerts_v2", "automatable": True},
        ],
        _findings=[
            {"title": "MFA no se exige para todas las cuentas privilegiadas de Entra/M365", "control_family": "Portable SaaS Baseline", "severity": "high", "mitre_ttps": ["T1078"]},
            {"title": "External sharing y guest access sin restricciones uniformes", "control_family": "Portable SaaS Baseline", "severity": "medium", "mitre_ttps": ["T1530", "T1041"]},
        ],
    ),
    "servicenow": ProviderEngine(
        name="servicenow",
        profile=PROVIDER_PROFILES["servicenow"],
        _discovery_commands=[
            "curl -s -u <user>:<token> https://{account_ref}.service-now.com/api/now/table/sys_user_role",
            "curl -s -u <user>:<token> https://{account_ref}.service-now.com/api/now/table/sys_properties?sysparm_query=nameSTARTSWITHglide",
            "curl -s -u <user>:<token> https://{account_ref}.service-now.com/api/now/table/syslog_application",
        ],
        _control_checks=[
            {"control_id": "SaaS-SN-01", "command": "curl -s -u <user>:<token> https://{account_ref}.service-now.com/api/now/table/sys_user_has_role?sysparm_query=role.name=admin", "automatable": True},
            {"control_id": "SaaS-SN-02", "command": "curl -s -u <user>:<token> https://{account_ref}.service-now.com/api/now/table/sys_properties?sysparm_query=name=glide.authenticate.multisso.enabled", "automatable": True},
            {"control_id": "SaaS-SN-03", "command": "curl -s -u <user>:<token> https://{account_ref}.service-now.com/api/now/table/syslog_application", "automatable": True},
        ],
        _findings=[
            {"title": "Administradores de ServiceNow sin gobierno continuo ni revisión de roles", "control_family": "Portable SaaS Baseline", "severity": "high", "mitre_ttps": ["T1078", "T1098"]},
            {"title": "Propiedades de autenticación y logging no están endurecidas de forma homogénea", "control_family": "Portable SaaS Baseline", "severity": "medium", "mitre_ttps": ["T1562"]},
        ],
    ),
    "salesforce": ProviderEngine(
        name="salesforce",
        profile=PROVIDER_PROFILES["salesforce"],
        _discovery_commands=[
            "sfdx force:org:display -u {account_ref}",
            "sfdx force:data:soql:query -u {account_ref} -q \"SELECT Id, Username, Profile.Name FROM User WHERE IsActive = true\"",
            "sfdx force:data:soql:query -u {account_ref} -q \"SELECT Id, EventType FROM EventLogFile\"",
        ],
        _control_checks=[
            {"control_id": "SaaS-SF-01", "command": "sfdx force:data:soql:query -u {account_ref} -q \"SELECT Id FROM TwoFactorMethodsInfo\"", "automatable": True},
            {"control_id": "SaaS-SF-02", "command": "sfdx force:data:soql:query -u {account_ref} -q \"SELECT Id, IsPasswordLocked FROM User\"", "automatable": True},
            {"control_id": "SaaS-SF-03", "command": "sfdx force:data:soql:query -u {account_ref} -q \"SELECT Id, MasterLabel FROM AuthProvider\"", "automatable": True},
        ],
        _findings=[
            {"title": "MFA y session settings de Salesforce no cubren perfiles administrativos completos", "control_family": "Portable SaaS Baseline", "severity": "high", "mitre_ttps": ["T1078"]},
            {"title": "Connected Apps e integraciones externas requieren revisión de privilegios y scopes", "control_family": "Portable SaaS Baseline", "severity": "medium", "mitre_ttps": ["T1550", "T1098"]},
        ],
    ),
    "snowflake": ProviderEngine(
        name="snowflake",
        profile=PROVIDER_PROFILES["snowflake"],
        _discovery_commands=[
            "snowsql -a {account_ref} -q \"SHOW PARAMETERS LIKE 'MFA_AUTHENTICATION_METHODS' IN ACCOUNT\"",
            "snowsql -a {account_ref} -q \"SHOW NETWORK POLICIES\"",
            "snowsql -a {account_ref} -q \"SHOW SHARES\"",
            "snowsql -a {account_ref} -q \"SELECT * FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY LIMIT 50\"",
        ],
        _control_checks=[
            {"control_id": "SaaS-SNOW-01", "command": "snowsql -a {account_ref} -q \"SHOW USERS\"", "automatable": True},
            {"control_id": "SaaS-SNOW-02", "command": "snowsql -a {account_ref} -q \"SHOW NETWORK POLICIES\"", "automatable": True},
            {"control_id": "SaaS-SNOW-03", "command": "snowsql -a {account_ref} -q \"SHOW SHARES\"", "automatable": True},
        ],
        _findings=[
            {"title": "Usuarios privilegiados de Snowflake sin MFA consistente o políticas de red asociadas", "control_family": "Portable SaaS Baseline", "severity": "high", "mitre_ttps": ["T1078", "T1046"]},
            {"title": "Data sharing externo y monitoreo de logins requieren hardening adicional", "control_family": "Portable SaaS Baseline", "severity": "medium", "mitre_ttps": ["T1530", "T1041"]},
        ],
    ),
}


def provider_options() -> List[str]:
    return list(PROVIDER_PROFILES.keys())
