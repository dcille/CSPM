# CSPM Portable (Web Portal)

Portal web de **Cloud Security Posture Management** portable (Linux/Windows/contenedores) con persistencia en SQLite.

## Qué incluye
- Portal web con Streamlit.
- Wizard inicial (empresa + auditores).
- Modo demo y conmutación entre clientes.
- Base de datos SQLite (`~/.cspm_portable/cspm.db`) para clientes, cuentas, hallazgos y controles.
- Inventario y ABM de cuentas multicloud y tenants SaaS.
- Motores read-only AWS, Azure, GCP, OCI, Microsoft 365, ServiceNow, Salesforce y Snowflake.
- Catálogo **CCMv4.1 con 207 controles** y catálogo propio con baselines cloud/SaaS inspirados en Prowler y ElectricEye.
- Controles de AWS SRA, Azure Security Benchmark, GCP Security Foundations, OCI Security Zones y una capa adicional `Portable Provider Baseline` + `Portable SaaS Baseline`.
- Mapeo MITRE ATT&CK Cloud y simulación kill chain read-only.
- Informes ejecutivo/técnico descargables en Markdown.

## Enfoque del producto propio
Este proyecto ahora combina:
- **Inspiración de Prowler** para ampliar cobertura multi-cloud, posture baseline y hallazgos por proveedor.
- **Inspiración de ElectricEye** para sumar una capa tipo SSPM/SaaS sobre Microsoft 365, ServiceNow, Salesforce y Snowflake.
- **Baselines propios** (`Portable Provider Baseline` y `Portable SaaS Baseline`) para mantener identidad propia del producto y no copiar literalmente los proyectos origen.

## Ejecutar local
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

## Ejecutar con Docker
```bash
docker compose up --build
```

Luego abre: `http://localhost:8501`

- La data persistente queda en el volumen `cspm_data`.
- En contenedor, la BD vive en `/root/.cspm_portable/cspm.db`.
- El catálogo de controles se sincroniza automáticamente al iniciar la app, incluyendo nuevas extensiones cloud/SaaS.
