from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from cspm_portable.controls.catalog import all_controls


class SQLiteStore:
    def __init__(self, root: Path | None = None):
        self.root = root or Path.home() / ".cspm_portable"
        self.root.mkdir(parents=True, exist_ok=True)
        self.db_file = self.root / "cspm.db"
        self.conn = sqlite3.connect(self.db_file)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()
        self._sync_controls_catalog()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS clients (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                company_name TEXT NOT NULL,
                auditors_json TEXT NOT NULL,
                demo_mode INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                cloud TEXT NOT NULL,
                name TEXT NOT NULL,
                account_ref TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                FOREIGN KEY(client_id) REFERENCES clients(id)
            );

            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                title TEXT NOT NULL,
                control_family TEXT NOT NULL,
                severity TEXT NOT NULL,
                cloud TEXT NOT NULL,
                account_id TEXT NOT NULL,
                status TEXT NOT NULL,
                mitre_ttps_json TEXT NOT NULL,
                FOREIGN KEY(client_id) REFERENCES clients(id)
            );

            CREATE TABLE IF NOT EXISTS controls (
                framework TEXT NOT NULL,
                control_id TEXT NOT NULL,
                title TEXT NOT NULL,
                domain TEXT NOT NULL,
                automatable INTEGER NOT NULL,
                automation_notes TEXT NOT NULL,
                command TEXT NOT NULL,
                PRIMARY KEY(framework, control_id)
            );
            """
        )
        self.conn.commit()

    def _sync_controls_catalog(self) -> None:
        rows = all_controls()
        self.conn.executemany(
            """
            INSERT INTO controls(framework, control_id, title, domain, automatable, automation_notes, command)
            VALUES(?,?,?,?,?,?,?)
            ON CONFLICT(framework, control_id) DO UPDATE SET
                title=excluded.title,
                domain=excluded.domain,
                automatable=excluded.automatable,
                automation_notes=excluded.automation_notes,
                command=excluded.command
            """,
            [
                (
                    r["framework"],
                    r["control_id"],
                    r["title"],
                    r["domain"],
                    1 if r["automatable"] else 0,
                    r["automation_notes"],
                    r["command"],
                )
                for r in rows
            ],
        )
        self.conn.commit()

    def list_clients(self) -> List[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM clients ORDER BY created_at DESC").fetchall()

    def create_client(self, payload: Dict[str, Any]) -> None:
        self.conn.execute(
            "INSERT INTO clients(id,name,company_name,auditors_json,demo_mode,created_at) VALUES(?,?,?,?,?,?)",
            (
                payload["id"],
                payload["name"],
                payload["company_name"],
                json.dumps(payload["auditors"]),
                1 if payload.get("demo_mode") else 0,
                payload["created_at"],
            ),
        )
        self.conn.commit()

    def set_demo_mode(self, client_id: str, demo_mode: bool) -> None:
        self.conn.execute("UPDATE clients SET demo_mode=? WHERE id=?", (1 if demo_mode else 0, client_id))
        self.conn.commit()

    def list_accounts(self, client_id: str) -> List[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM accounts WHERE client_id=? ORDER BY cloud,name", (client_id,)).fetchall()

    def upsert_account(self, payload: Dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO accounts(id,client_id,cloud,name,account_ref,enabled,metadata_json)
            VALUES(?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                cloud=excluded.cloud,
                name=excluded.name,
                account_ref=excluded.account_ref,
                enabled=excluded.enabled,
                metadata_json=excluded.metadata_json
            """,
            (
                payload["id"],
                payload["client_id"],
                payload["cloud"],
                payload["name"],
                payload["account_ref"],
                1 if payload.get("enabled", True) else 0,
                json.dumps(payload.get("metadata", {})),
            ),
        )
        self.conn.commit()

    def delete_account(self, account_id: str) -> None:
        self.conn.execute("DELETE FROM accounts WHERE id=?", (account_id,))
        self.conn.commit()

    def replace_findings(self, client_id: str, findings: List[Dict[str, Any]]) -> None:
        self.conn.execute("DELETE FROM findings WHERE client_id=?", (client_id,))
        self.conn.executemany(
            "INSERT INTO findings(id,client_id,title,control_family,severity,cloud,account_id,status,mitre_ttps_json) VALUES(?,?,?,?,?,?,?,?,?)",
            [
                (
                    f["id"],
                    client_id,
                    f["title"],
                    f["control_family"],
                    f["severity"],
                    f["cloud"],
                    f["account_id"],
                    f["status"],
                    json.dumps(f.get("mitre_ttps", [])),
                )
                for f in findings
            ],
        )
        self.conn.commit()

    def list_findings(self, client_id: str) -> List[Dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM findings WHERE client_id=?", (client_id,)).fetchall()
        return [
            {
                **dict(r),
                "mitre_ttps": json.loads(r["mitre_ttps_json"]),
            }
            for r in rows
        ]

    def list_controls(self, framework: Optional[str] = None) -> List[sqlite3.Row]:
        if framework:
            return self.conn.execute("SELECT * FROM controls WHERE framework=? ORDER BY control_id", (framework,)).fetchall()
        return self.conn.execute("SELECT * FROM controls ORDER BY framework, control_id").fetchall()
