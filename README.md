# CSPM Portable (Web Portal)

Portal web de **Cloud Security Posture Management** portable (Linux/Windows/contenedores) con persistencia en SQLite.

## Qué incluye
- Portal web con Streamlit.
- Wizard inicial (empresa + auditores).
- Modo demo y conmutación entre clientes.
- Base de datos SQLite (`~/.cspm_portable/cspm.db`) para clientes, cuentas, hallazgos y controles.
- Inventario y ABM de cuentas multicloud.
- Motores read-only AWS, Azure, GCP y OCI.
- Catálogo **CCMv4.1 con 207 controles** y clasificación automatizable/no automatizable.
- Controles de AWS SRA, Azure Security Benchmark, GCP Security Foundations y OCI Security Zones, con comandos sugeridos.
- Mapeo MITRE ATT&CK Cloud y simulación kill chain read-only.
- Informes ejecutivo/técnico descargables en Markdown.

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
