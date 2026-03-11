from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st

from cspm_portable.demo import demo_accounts_payload, demo_client_payload
from cspm_portable.engines.providers import ENGINES
from cspm_portable.kill_chain import simulate_kill_chain
from cspm_portable.models import CloudAccount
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


clients = store.list_clients()
if "active_client_id" not in st.session_state:
    st.session_state.active_client_id = clients[0]["id"] if clients else None

st.title("🌐 CSPM Web Portal")
st.caption("Portal web portable con base de datos SQLite local para Linux/Windows/contenedores.")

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

st.subheader(f"Cliente: {client['name']} {'(DEMO)' if client['demo_mode'] else ''}")
st.caption(f"Auditores: {', '.join(json.loads(client['auditors_json'])) or 'N/D'}")

c1, c2, c3 = st.columns(3)
c1.metric("Cuentas", len(accounts_rows))
c2.metric("Hallazgos", len(findings))
c3.metric("Controles CCMv4.1 cargados", len(store.list_controls('CCMv4.1')))

st.markdown("## Inventario de cuentas")
if accounts_rows:
    inv_df = pd.DataFrame([dict(r) for r in accounts_rows])
    inv_df["enabled"] = inv_df["enabled"].map({1: "yes", 0: "no"})
    st.dataframe(inv_df[["id", "cloud", "name", "account_ref", "enabled"]], use_container_width=True)
    cc = inv_df.groupby("cloud").size().reset_index(name="count")
    st.plotly_chart(px.bar(cc, x="cloud", y="count", title="Dashboard general por nube"), use_container_width=True)
else:
    st.warning("No hay cuentas")

with st.expander("Gestionar cuentas (integrar/modificar/desactivar/eliminar)"):
    a1, a2, a3, a4 = st.columns(4)
    cloud = a1.selectbox("Nube", ["aws", "azure", "gcp", "oci"])
    name = a2.text_input("Nombre")
    ref = a3.text_input("Ref")
    if a4.button("Integrar") and name and ref:
        store.upsert_account({"id": str(uuid.uuid4()), "client_id": client["id"], "cloud": cloud, "name": name, "account_ref": ref, "enabled": True})
        st.rerun()

    for row in accounts_rows:
        r1, r2, r3, r4, r5 = st.columns([2, 2, 2, 1, 1])
        r1.write(f"{row['name']} ({row['cloud']})")
        new_name = r2.text_input(f"name-{row['id']}", row["name"], label_visibility="collapsed")
        new_ref = r3.text_input(f"ref-{row['id']}", row["account_ref"], label_visibility="collapsed")
        if r4.button("Act/Des", key=f"toggle-{row['id']}"):
            store.upsert_account({"id": row["id"], "client_id": client["id"], "cloud": row["cloud"], "name": new_name, "account_ref": new_ref, "enabled": not bool(row["enabled"])})
            st.rerun()
        if r5.button("Eliminar", key=f"del-{row['id']}"):
            store.delete_account(row["id"])
            st.rerun()
        store.upsert_account({"id": row["id"], "client_id": client["id"], "cloud": row["cloud"], "name": new_name, "account_ref": new_ref, "enabled": bool(row["enabled"])})

st.markdown("## Controles")
ccm_controls = store.list_controls("CCMv4.1")
st.write(f"CCMv4.1 cargado: **{len(ccm_controls)} controles**")
auto_yes = sum(1 for c in ccm_controls if c["automatable"] == 1)
st.write(f"Automatizables: **{auto_yes}** | No automatizables: **{len(ccm_controls)-auto_yes}**")
if st.checkbox("Ver tabla CCMv4.1 (207)"):
    st.dataframe(pd.DataFrame([dict(c) for c in ccm_controls]), use_container_width=True)

cloud_controls = [dict(c) for c in store.list_controls() if c["framework"] != "CCMv4.1"]
if st.checkbox("Ver controles de nubes con comando"):
    st.dataframe(pd.DataFrame(cloud_controls), use_container_width=True)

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
st.markdown("## MITRE ATT&CK Cloud")
if findings:
    rows = []
    for f in findings:
        for t in f["mitre_ttps"]:
            rows.append({"ttp": t, "cloud": f["cloud"], "finding": f["title"]})
    mdf = pd.DataFrame(rows)
    st.dataframe(mdf, use_container_width=True)
    st.plotly_chart(px.histogram(mdf, x="ttp", color="cloud"), use_container_width=True)
else:
    st.info("Sin hallazgos aún")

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
from cspm_portable.models import Finding
obj.findings = [Finding(id=f["id"], title=f["title"], control_family=f["control_family"], severity=f["severity"], cloud=f["cloud"], account_id=f["account_id"], status=f["status"], mitre_ttps=f["mitre_ttps"]) for f in findings]

st.download_button("Descargar informe ejecutivo", executive_report(obj), file_name=f"executive-{client['id']}.md")
st.download_button("Descargar informe técnico", technical_report(obj), file_name=f"technical-{client['id']}.md")

if findings:
    sev = Counter(f["severity"] for f in findings)
    sdf = pd.DataFrame([{"severity": k, "count": v} for k, v in sev.items()])
    st.plotly_chart(px.pie(sdf, names="severity", values="count"), use_container_width=True)
