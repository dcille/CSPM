from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st

from cspm_portable.demo import demo_accounts_payload, demo_client_payload
from cspm_portable.engines.providers import ENGINES, PROVIDER_PROFILES, provider_options
from cspm_portable.kill_chain import simulate_kill_chain
from cspm_portable.models import CloudAccount, Finding
from cspm_portable.reports.generator import executive_report, technical_report
from cspm_portable.storage import SQLiteStore

st.set_page_config(page_title="CSPM Portal", layout="wide")
store = SQLiteStore()


def to_account(row):
    return CloudAccount(
        id=row["id"],
        cloud=row["cloud"],
        name=row["name"],
        account_ref=row["account_ref"],
        enabled=bool(row["enabled"]),
        metadata=json.loads(row["metadata_json"]),
    )


def provider_label(provider_key: str) -> str:
    profile = PROVIDER_PROFILES.get(provider_key)
    if not profile:
        return provider_key
    badge = "☁️" if profile.provider_type == "cloud" else "🔐"
    return f"{badge} {profile.label}"


clients = store.list_clients()
if "active_client_id" not in st.session_state:
    st.session_state.active_client_id = clients[0]["id"] if clients else None

st.title("🌐 CSPM Web Portal")
st.caption("CSPM/SSPM portable con SQLite local, cobertura multi-cloud inspirada en Prowler y SaaS baselines inspirados en ElectricEye.")

with st.sidebar:
    st.header("Clientes")

    if st.button("Crear cliente demo"):
        payload = demo_client_payload()
        store.create_client(payload)
        for acc in demo_accounts_payload(payload["id"]):
            store.upsert_account(acc)
        st.session_state.active_client_id = payload["id"]
        st.rerun()

    with st.expander("Wizard inicial"):
        cname = st.text_input("Empresa")
        auditors = st.text_input("Auditores (coma)")
        if st.button("Guardar cliente") and cname.strip():
            cid = str(uuid.uuid4())
            store.create_client(
                {
                    "id": cid,
                    "name": cname.strip(),
                    "company_name": cname.strip(),
                    "auditors": [a.strip() for a in auditors.split(",") if a.strip()],
                    "demo_mode": False,
                    "created_at": datetime.utcnow().isoformat(),
                }
            )
            st.session_state.active_client_id = cid
            st.rerun()

    clients = store.list_clients()
    if clients:
        options = [c["id"] for c in clients]
        name_map = {c["id"]: c["name"] for c in clients}
        idx = options.index(st.session_state.active_client_id) if st.session_state.active_client_id in options else 0
        st.session_state.active_client_id = st.selectbox("Cliente activo", options, index=idx, format_func=lambda i: name_map[i])
        if st.button("Salir de modo demo"):
            store.set_demo_mode(st.session_state.active_client_id, False)
            st.rerun()

if not st.session_state.active_client_id:
    st.info("Crea un cliente con wizard o modo demo.")
    st.stop()

client = next(c for c in store.list_clients() if c["id"] == st.session_state.active_client_id)
accounts_rows = store.list_accounts(client["id"])
findings = store.list_findings(client["id"])
accounts = [to_account(r) for r in accounts_rows]
provider_counter = Counter(acc.cloud for acc in accounts)
provider_type_counter = Counter(PROVIDER_PROFILES.get(acc.cloud).provider_type for acc in accounts if acc.cloud in PROVIDER_PROFILES)

st.subheader(f"Cliente: {client['name']} {'(DEMO)' if client['demo_mode'] else ''}")
st.caption(f"Auditores: {', '.join(json.loads(client['auditors_json'])) or 'N/D'}")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Plataformas", len(accounts_rows))
c2.metric("Hallazgos", len(findings))
c3.metric("Cloud", provider_type_counter.get("cloud", 0))
c4.metric("SaaS", provider_type_counter.get("saas", 0))

if provider_counter:
    coverage_df = pd.DataFrame(
        [
            {
                "provider": provider_label(key),
                "type": PROVIDER_PROFILES[key].provider_type,
                "count": count,
                "framework": PROVIDER_PROFILES[key].framework,
            }
            for key, count in sorted(provider_counter.items())
            if key in PROVIDER_PROFILES
        ]
    )
    st.plotly_chart(px.bar(coverage_df, x="provider", y="count", color="type", title="Cobertura inventariada por proveedor"), use_container_width=True)

st.markdown("## Inventario de cuentas y tenants")
if accounts_rows:
    inv_df = pd.DataFrame([dict(r) for r in accounts_rows])
    inv_df["enabled"] = inv_df["enabled"].map({1: "yes", 0: "no"})
    inv_df["provider"] = inv_df["cloud"].map(provider_label)
    inv_df["type"] = inv_df["cloud"].map(lambda p: PROVIDER_PROFILES.get(p).provider_type if p in PROVIDER_PROFILES else "unknown")
    st.dataframe(inv_df[["id", "provider", "type", "name", "account_ref", "enabled"]], use_container_width=True)
else:
    st.warning("No hay cuentas ni tenants cargados.")

with st.expander("Gestionar plataformas (integrar/modificar/desactivar/eliminar)"):
    a1, a2, a3, a4 = st.columns(4)
    provider = a1.selectbox("Proveedor", provider_options(), format_func=provider_label)
    name = a2.text_input("Nombre")
    ref = a3.text_input("Cuenta/Tenant/Instancia")
    if a4.button("Integrar") and name and ref:
        store.upsert_account({"id": str(uuid.uuid4()), "client_id": client["id"], "cloud": provider, "name": name, "account_ref": ref, "enabled": True})
        st.rerun()

    st.caption("☁️ cloud = AWS/Azure/GCP/OCI | 🔐 saas = Microsoft 365, ServiceNow, Salesforce y Snowflake.")
    for row in accounts_rows:
        r1, r2, r3, r4, r5 = st.columns([2, 2, 2, 1, 1])
        r1.write(f"{provider_label(row['cloud'])} · {row['name']}")
        new_name = r2.text_input(f"name-{row['id']}", row["name"], label_visibility="collapsed")
        new_ref = r3.text_input(f"ref-{row['id']}", row["account_ref"], label_visibility="collapsed")
        if r4.button("Act/Des", key=f"toggle-{row['id']}"):
            store.upsert_account({"id": row["id"], "client_id": client["id"], "cloud": row["cloud"], "name": new_name, "account_ref": new_ref, "enabled": not bool(row["enabled"])})
            st.rerun()
        if r5.button("Eliminar", key=f"del-{row['id']}"):
            store.delete_account(row["id"])
            st.rerun()
        store.upsert_account({"id": row["id"], "client_id": client["id"], "cloud": row["cloud"], "name": new_name, "account_ref": new_ref, "enabled": bool(row["enabled"])})

st.markdown("## Catálogo de controles")
all_controls = [dict(c) for c in store.list_controls()]
framework_counter = Counter(c["framework"] for c in all_controls)
auto_yes = sum(1 for c in all_controls if c["automatable"] == 1)
ccm_controls = [c for c in all_controls if c["framework"] == "CCMv4.1"]
st.write(f"CCMv4.1 cargado: **{len(ccm_controls)} controles**")
st.write(f"Controles propios cloud/SaaS: **{len(all_controls) - len(ccm_controls)}**")
st.write(f"Automatizables: **{auto_yes}** | No automatizables: **{len(all_controls) - auto_yes}**")

framework_df = pd.DataFrame(
    [{"framework": framework, "controls": total} for framework, total in sorted(framework_counter.items())]
)
st.plotly_chart(px.bar(framework_df, x="framework", y="controls", title="Cobertura por framework"), use_container_width=True)

if st.checkbox("Ver tabla completa de controles"):
    controls_df = pd.DataFrame(all_controls)
    st.dataframe(controls_df[["framework", "control_id", "title", "domain", "automatable", "command"]], use_container_width=True)

if st.button("Ejecutar motores read-only"):
    findings_payload = []
    for row in accounts_rows:
        if not bool(row["enabled"]):
            continue
        acc = to_account(row)
        eng = ENGINES.get(acc.cloud)
        if eng:
            findings_payload.extend([f.__dict__ for f in eng.collect_findings(acc)])
    store.replace_findings(client["id"], findings_payload)
    st.rerun()

findings = store.list_findings(client["id"])
st.markdown("## MITRE ATT&CK Cloud / SaaS")
if findings:
    rows = []
    for f in findings:
        for t in f["mitre_ttps"]:
            rows.append({"ttp": t, "provider": provider_label(f["cloud"]), "finding": f["title"]})
    mdf = pd.DataFrame(rows)
    st.dataframe(mdf, use_container_width=True)
    st.plotly_chart(px.histogram(mdf, x="ttp", color="provider", title="Cobertura de TTPs detectados"), use_container_width=True)
else:
    st.info("Sin hallazgos aún.")

st.markdown("## Kill Chain teórica (read-only)")
uncovered = [t for f in findings for t in f["mitre_ttps"]]
steps = simulate_kill_chain(uncovered)
stop = st.button("Parar simulación")
for i, step in enumerate(steps, 1):
    status = "✅ avanza" if step.can_advance and not stop else "🛑 bloqueada"
    st.write(f"{i}. {step.stage} [{step.ttp}] - {status}")
    st.code(step.command, language="bash")
    if not step.can_advance or stop:
        st.caption(f"Control que la bloquea: {step.blocked_by}")
        break

st.markdown("## Informes")
class ClientObj:
    def __init__(self, name, accounts, findings):
        self.name = name
        self.accounts = accounts
        self.findings = findings


obj = ClientObj(client["name"], [to_account(r) for r in accounts_rows], [])
obj.findings = [
    Finding(
        id=f["id"],
        title=f["title"],
        control_family=f["control_family"],
        severity=f["severity"],
        cloud=f["cloud"],
        account_id=f["account_id"],
        status=f["status"],
        mitre_ttps=f["mitre_ttps"],
    )
    for f in findings
]

st.download_button("Descargar informe ejecutivo", executive_report(obj), file_name=f"executive-{client['id']}.md")
st.download_button("Descargar informe técnico", technical_report(obj), file_name=f"technical-{client['id']}.md")

if findings:
    sev = Counter(f["severity"] for f in findings)
    sdf = pd.DataFrame([{"severity": k, "count": v} for k, v in sev.items()])
    st.plotly_chart(px.pie(sdf, names="severity", values="count", title="Distribución por severidad"), use_container_width=True)
