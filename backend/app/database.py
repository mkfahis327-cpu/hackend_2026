"""SQLite persistence layer for scans and normalized findings."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional


DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "hackend.db"


def get_db_path() -> Path:
    """Resolve database path dynamically from HACKEND_DB for test isolation."""
    raw = os.getenv("HACKEND_DB")
    return Path(raw) if raw else DEFAULT_DB_PATH


def get_connection() -> sqlite3.Connection:
    """Open a SQLite connection with schema migration applied."""
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    _ensure_schema(conn)
    return conn


@contextmanager
def _db() -> Iterator[sqlite3.Connection]:
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL DEFAULT 'website',
            target TEXT NOT NULL,
            created_at TEXT NOT NULL,
            summary_json TEXT NOT NULL DEFAULT '{}',
            result_json TEXT NOT NULL,
            ai_analysis TEXT DEFAULT '',
            ai_model TEXT DEFAULT ''
        )
        """
    )

    existing_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()
    }
    migrations = {
        "scan_type": "ALTER TABLE scans ADD COLUMN scan_type TEXT NOT NULL DEFAULT 'website'",
        "summary_json": "ALTER TABLE scans ADD COLUMN summary_json TEXT NOT NULL DEFAULT '{}'",
        "ai_analysis": "ALTER TABLE scans ADD COLUMN ai_analysis TEXT DEFAULT ''",
        "ai_model": "ALTER TABLE scans ADD COLUMN ai_model TEXT DEFAULT ''",
    }
    for col, sql in migrations.items():
        if col not in existing_cols:
            conn.execute(sql)

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            rule_id TEXT DEFAULT '',
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'Scanner',
            asset TEXT NOT NULL,
            detail TEXT NOT NULL,
            fix TEXT NOT NULL,
            evidence TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Open',
            confidence TEXT DEFAULT 'High',
            assessment_status TEXT NOT NULL DEFAULT 'confirmed_observation',
            line_number INTEGER,
            configuration_example TEXT DEFAULT '',
            documentation_url TEXT DEFAULT '',
            ai_hypothesis_json TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        )
        """
    )
    existing_finding_cols = {
        row["name"] for row in conn.execute("PRAGMA table_info(findings)").fetchall()
    }
    if "configuration_example" not in existing_finding_cols:
        conn.execute("ALTER TABLE findings ADD COLUMN configuration_example TEXT DEFAULT ''")
    if "documentation_url" not in existing_finding_cols:
        conn.execute("ALTER TABLE findings ADD COLUMN documentation_url TEXT DEFAULT ''")
    adding_assessment_status = "assessment_status" not in existing_finding_cols
    if adding_assessment_status:
        conn.execute(
            "ALTER TABLE findings ADD COLUMN assessment_status TEXT NOT NULL DEFAULT 'confirmed_observation'"
        )
        conn.execute(
            """
            UPDATE findings
            SET assessment_status = 'potential_vulnerability'
            WHERE LOWER(COALESCE(confidence, '')) LIKE '%heuristic%'
               OR LOWER(COALESCE(source, '')) LIKE '%static%'
            """
        )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS custom_threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            simple_description TEXT NOT NULL,
            threat_proof TEXT NOT NULL,
            fix_summary TEXT NOT NULL,
            fix_snippet TEXT DEFAULT '',
            cwe_id TEXT DEFAULT '',
            owasp_category TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            file_count INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS project_patches (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            finding_id INTEGER,
            file_path TEXT NOT NULL,
            original_content TEXT NOT NULL,
            proposed_content TEXT NOT NULL,
            diff TEXT NOT NULL,
            explanation TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS opencode_sessions (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_role_assignments (
            role TEXT PRIMARY KEY,
            provider_type TEXT NOT NULL,
            base_url TEXT NOT NULL,
            model_id TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS inference_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider_type TEXT NOT NULL,
            model_id TEXT NOT NULL,
            purpose TEXT NOT NULL,
            latency_ms REAL,
            tokens_per_second REAL,
            input_tokens INTEGER,
            output_tokens INTEGER,
            success INTEGER NOT NULL,
            error TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_inference_events_created ON inference_events(created_at DESC)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS model_benchmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider_type TEXT NOT NULL,
            model_id TEXT NOT NULL,
            result_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()


def _normalize_severity(raw: str) -> str:
    val = str(raw or "Info").strip().lower()
    mapping = {
        "critical": "Critical",
        "high": "High",
        "issue": "High",
        "medium": "Medium",
        "warning": "Medium",
        "low": "Low",
        "info": "Info",
        "pass": "Pass",
    }
    return mapping.get(val, "Info")


def _assessment_status(item: dict[str, Any]) -> str:
    supplied = str(item.get("assessment_status") or "").strip().lower()
    if supplied in {"confirmed_observation", "potential_vulnerability"}:
        return supplied
    confidence = str(item.get("confidence") or "").lower()
    source = str(item.get("source") or "").lower()
    if "heuristic" in confidence or "static" in source:
        return "potential_vulnerability"
    return "confirmed_observation"


def save_scan(
    scan_type: str,
    target: str,
    summary: dict[str, Any],
    result: dict[str, Any],
    findings: list[dict[str, Any]],
) -> tuple[int, str, list[dict[str, Any]]]:
    """Persist a scan record and all child findings inside a single transaction."""
    created_at = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (scan_type, target, created_at, summary_json, result_json, ai_analysis, ai_model)
            VALUES (?, ?, ?, ?, ?, '', '')
            """,
            (scan_type, target, created_at, json.dumps(summary), json.dumps(result)),
        )
        scan_id = int(cur.lastrowid)

        persisted_findings: list[dict[str, Any]] = []
        for idx, item in enumerate(findings, start=1):
            sev = _normalize_severity(item.get("severity", "Info"))
            rule_id = str(item.get("rule_id") or item.get("rule") or f"CHK-{idx:03d}")
            source = str(item.get("source") or "Scanner")
            asset = str(item.get("asset") or item.get("file") or target)
            detail = str(item.get("detail") or "")
            fix = str(item.get("fix") or item.get("recommendation") or "")
            evidence = str(item.get("evidence") or "")
            configuration_example = str(item.get("configuration_example") or "")
            documentation_url = str(item.get("documentation_url") or "")
            status = str(item.get("status") or "Open")
            confidence = str(item.get("confidence") or "High")
            assessment_status = _assessment_status(item)
            line_number = item.get("line_number") or item.get("line")

            fcur = conn.execute(
                """
                INSERT INTO findings (
                    scan_id, rule_id, title, category, severity, source,
                    asset, detail, fix, evidence, status, confidence, assessment_status, line_number,
                    configuration_example, documentation_url, ai_hypothesis_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)
                """,
                (
                    scan_id,
                    rule_id,
                    str(item.get("title") or "Security observation"),
                    str(item.get("category") or "General"),
                    sev,
                    source,
                    asset,
                    detail,
                    fix,
                    evidence,
                    status,
                    confidence,
                    assessment_status,
                    int(line_number) if line_number is not None else None,
                    configuration_example,
                    documentation_url,
                    created_at,
                ),
            )
            finding_id = int(fcur.lastrowid)
            persisted_findings.append(
                {
                    "id": finding_id,
                    "scan_id": scan_id,
                    "rule_id": rule_id,
                    "title": str(item.get("title") or "Security observation"),
                    "category": str(item.get("category") or "General"),
                    "severity": sev,
                    "source": source,
                    "asset": asset,
                    "detail": detail,
                    "fix": fix,
                    "evidence": evidence,
                    "status": status,
                    "confidence": confidence,
                    "assessment_status": assessment_status,
                    "line_number": int(line_number) if line_number is not None else None,
                    "configuration_example": configuration_example,
                    "documentation_url": documentation_url,
                    "ai_hypothesis": None,
                }
            )

        updated_result = {**result, "id": scan_id, "scan_type": scan_type, "created_at": created_at, "findings": persisted_findings}
        conn.execute(
            "UPDATE scans SET result_json = ? WHERE id = ?",
            (json.dumps(updated_result), scan_id),
        )
        conn.commit()
    return scan_id, created_at, persisted_findings


def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
    ai_hyp = None
    if row["ai_hypothesis_json"]:
        try:
            ai_hyp = json.loads(row["ai_hypothesis_json"])
        except ValueError:
            ai_hyp = None
    return {
        "id": row["id"],
        "scan_id": row["scan_id"],
        "rule_id": row["rule_id"],
        "title": row["title"],
        "category": row["category"],
        "severity": row["severity"],
        "source": row["source"],
        "asset": row["asset"],
        "detail": row["detail"],
        "fix": row["fix"],
        "evidence": row["evidence"],
        "status": row["status"],
        "confidence": row["confidence"],
        "assessment_status": row["assessment_status"],
        "line_number": row["line_number"],
        "configuration_example": row["configuration_example"] or "",
        "documentation_url": row["documentation_url"] or "",
        "ai_hypothesis": ai_hyp,
        "created_at": row["created_at"],
    }


def list_scans(limit: int = 50, scan_type: Optional[str] = None) -> list[dict[str, Any]]:
    with _db() as conn:
        if scan_type:
            rows = conn.execute(
                """
                SELECT id, scan_type, target, created_at, summary_json, result_json, ai_analysis, ai_model
                FROM scans WHERE scan_type = ? ORDER BY id DESC LIMIT ?
                """,
                (scan_type, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, scan_type, target, created_at, summary_json, result_json, ai_analysis, ai_model
                FROM scans ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()

    items: list[dict[str, Any]] = []
    for row in rows:
        data = json.loads(row["result_json"])
        summary = json.loads(row["summary_json"]) if row["summary_json"] and row["summary_json"] != "{}" else data.get("summary", {})
        items.append(
            {
                "id": row["id"],
                "scan_type": row["scan_type"] or data.get("scan_type", "website"),
                "target": row["target"],
                "created_at": row["created_at"],
                "summary": summary,
                "has_ai_analysis": bool(row["ai_analysis"]),
                "ai_model": row["ai_model"] or "",
            }
        )
    return items


def get_scan(scan_id: int) -> Optional[dict[str, Any]]:
    with _db() as conn:
        row = conn.execute(
            """
            SELECT id, scan_type, target, created_at, summary_json, result_json, ai_analysis, ai_model
            FROM scans WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()
        if not row:
            return None
        finding_rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC",
            (scan_id,),
        ).fetchall()

    data = json.loads(row["result_json"])
    findings = [_row_to_finding(r) for r in finding_rows] if finding_rows else data.get("findings", [])
    summary = json.loads(row["summary_json"]) if row["summary_json"] and row["summary_json"] != "{}" else data.get("summary", {})
    return {
        **data,
        "id": row["id"],
        "scan_type": row["scan_type"] or data.get("scan_type", "website"),
        "target": row["target"],
        "created_at": row["created_at"],
        "summary": summary,
        "findings": findings,
        "ai_analysis": row["ai_analysis"] or data.get("ai_analysis", ""),
        "ai_model": row["ai_model"] or data.get("ai_model", ""),
    }


def compare_website_scan(scan_id: int) -> Optional[dict[str, Any]]:
    """Compare a website scan with the preceding scan of the same target."""
    current = get_scan(scan_id)
    if not current:
        return None
    if current.get("scan_type") != "website":
        return {"scan_id": scan_id, "has_baseline": False, "reason": "Comparisons are available for website scans only."}

    with _db() as conn:
        previous_row = conn.execute(
            """
            SELECT id FROM scans
            WHERE scan_type = 'website' AND target = ? AND id < ?
            ORDER BY id DESC LIMIT 1
            """,
            (current["target"], scan_id),
        ).fetchone()
    if not previous_row:
        return {
            "scan_id": scan_id,
            "has_baseline": False,
            "reason": "Run another website scan for this exact target to create a comparison baseline.",
        }

    previous = get_scan(int(previous_row["id"]))
    if not previous:
        return {"scan_id": scan_id, "has_baseline": False, "reason": "The previous scan is no longer available."}

    def fingerprint(item: dict[str, Any]) -> tuple[str, str, str]:
        return (
            str(item.get("rule_id") or ""),
            str(item.get("title") or ""),
            str(item.get("asset") or ""),
        )

    before_findings = {fingerprint(item): item for item in previous.get("findings", [])}
    after_findings = {fingerprint(item): item for item in current.get("findings", [])}
    before_keys = set(before_findings)
    after_keys = set(after_findings)

    def flatten_configuration(scan: dict[str, Any]) -> dict[str, Any]:
        intel = scan.get("intelligence") or {}
        values: dict[str, Any] = {
            f"check:{key}": value for key, value in (scan.get("checks") or {}).items()
        }
        values.update({
            f"header:{key}": value
            for key, value in ((intel.get("security_headers") or {}).get("matrix") or {}).items()
        })
        cors = intel.get("cors_policy") or {}
        values.update({f"cors:{key}": cors.get(key) for key in (
            "allow_origin", "allow_credentials", "allow_methods", "allow_headers"
        )})
        for cookie in (intel.get("cookies") or {}).get("items", []):
            name = str(cookie.get("name") or "unnamed")
            values[f"cookie:{name}"] = {
                "secure": bool(cookie.get("secure")),
                "httponly": bool(cookie.get("httponly")),
                "samesite": cookie.get("samesite"),
            }
        return values

    before_config = flatten_configuration(previous)
    after_config = flatten_configuration(current)
    config_changes = [
        {
            "setting": key,
            "before": before_config.get(key),
            "after": after_config.get(key),
        }
        for key in sorted(before_config.keys() | after_config.keys())
        if before_config.get(key) != after_config.get(key)
    ]

    return {
        "scan_id": scan_id,
        "has_baseline": True,
        "previous_scan": {
            "id": previous["id"],
            "created_at": previous["created_at"],
        },
        "newly_detected": [after_findings[key] for key in sorted(after_keys - before_keys)],
        "resolved": [before_findings[key] for key in sorted(before_keys - after_keys)],
        "repeated": [after_findings[key] for key in sorted(before_keys & after_keys)],
        "configuration_changes": config_changes,
    }


def delete_scan(scan_id: int) -> bool:
    with _db() as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        conn.commit()
        return cur.rowcount > 0


def update_scan_ai(scan_id: int, analysis: str, model: str) -> bool:
    with _db() as conn:
        cur = conn.execute(
            "UPDATE scans SET ai_analysis = ?, ai_model = ? WHERE id = ?",
            (analysis[:40000], model[:200], scan_id),
        )
        conn.commit()
        return cur.rowcount > 0


def list_findings(
    scan_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    source: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if scan_id is not None:
        clauses.append("f.scan_id = ?")
        params.append(scan_id)
    if severity and severity.lower() != "all":
        clauses.append("LOWER(f.severity) = LOWER(?)")
        params.append(severity)
    if status and status.lower() != "all":
        clauses.append("LOWER(f.status) = LOWER(?)")
        params.append(status)
    if source and source.lower() != "all":
        clauses.append("LOWER(f.source) = LOWER(?)")
        params.append(source)
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(f.title LIKE ? OR f.asset LIKE ? OR f.detail LIKE ? OR f.rule_id LIKE ?)")
        params.extend([like, like, like, like])

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = f"""
        SELECT f.*, s.target AS scan_target, s.scan_type AS scan_type
        FROM findings f
        JOIN scans s ON s.id = f.scan_id
        {where}
        ORDER BY f.id DESC
        LIMIT ?
    """
    params.append(limit)
    with _db() as conn:
        rows = conn.execute(sql, params).fetchall()

    results = []
    for r in rows:
        item = _row_to_finding(r)
        item["scan_target"] = r["scan_target"]
        item["scan_type"] = r["scan_type"]
        results.append(item)
    return results


def update_finding_status(finding_id: int, status: str) -> Optional[dict[str, Any]]:
    with _db() as conn:
        cur = conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
        conn.commit()
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return _row_to_finding(row) if row else None


def update_finding_ai(finding_id: int, ai_hypothesis: dict[str, Any]) -> Optional[dict[str, Any]]:
    with _db() as conn:
        cur = conn.execute(
            "UPDATE findings SET ai_hypothesis_json = ? WHERE id = ?",
            (json.dumps(ai_hypothesis), finding_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return _row_to_finding(row) if row else None


def list_custom_threats() -> list[dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute("SELECT * FROM custom_threats ORDER BY id DESC").fetchall()
    return [
        {
            "id": f"custom-threat-{r['id']}",
            "db_id": r["id"],
            "name": r["name"],
            "category": r["category"],
            "severity": r["severity"],
            "is_emerging": True,
            "is_custom": True,
            "cwe_id": r["cwe_id"],
            "owasp_category": r["owasp_category"],
            "related_rules": [],
            "simple_description": r["simple_description"],
            "advanced_technical": r["simple_description"],
            "threat_proof": r["threat_proof"],
            "fix_summary": r["fix_summary"],
            "fix_snippet": r["fix_snippet"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def save_custom_threat(payload: dict[str, Any]) -> dict[str, Any]:
    created_at = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        cur = conn.execute(
            """
            INSERT INTO custom_threats (
                name, category, severity, simple_description, threat_proof,
                fix_summary, fix_snippet, cwe_id, owasp_category, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload["name"],
                payload["category"],
                payload["severity"],
                payload["simple_description"],
                payload["threat_proof"],
                payload["fix_summary"],
                payload.get("fix_snippet", ""),
                payload.get("cwe_id", ""),
                payload.get("owasp_category", ""),
                created_at,
            ),
        )
        new_id = int(cur.lastrowid)
        row = conn.execute("SELECT * FROM custom_threats WHERE id = ?", (new_id,)).fetchone()
    return {
        "id": f"custom-threat-{row['id']}",
        "db_id": row["id"],
        "name": row["name"],
        "category": row["category"],
        "severity": row["severity"],
        "is_emerging": True,
        "is_custom": True,
        "cwe_id": row["cwe_id"],
        "owasp_category": row["owasp_category"],
        "related_rules": [],
        "simple_description": row["simple_description"],
        "advanced_technical": row["simple_description"],
        "threat_proof": row["threat_proof"],
        "fix_summary": row["fix_summary"],
        "fix_snippet": row["fix_snippet"],
        "created_at": row["created_at"],
    }


def delete_custom_threat(db_id: int) -> bool:
    with _db() as conn:
        cur = conn.execute("DELETE FROM custom_threats WHERE id = ?", (db_id,))
        return cur.rowcount > 0


def save_project_record(
    project_id: str,
    name: str,
    file_count: int,
    total_bytes: int,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO projects (id, name, created_at, updated_at, file_count, total_bytes)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (project_id, name, now, now, file_count, total_bytes),
        )
    return {
        "id": project_id,
        "name": name,
        "created_at": now,
        "updated_at": now,
        "file_count": file_count,
        "total_bytes": total_bytes,
    }


def list_projects() -> list[dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, name, created_at, updated_at, file_count, total_bytes FROM projects ORDER BY updated_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def get_project(project_id: str) -> Optional[dict[str, Any]]:
    with _db() as conn:
        row = conn.execute(
            "SELECT id, name, created_at, updated_at, file_count, total_bytes FROM projects WHERE id = ?",
            (project_id,),
        ).fetchone()
    return dict(row) if row else None


def update_project_record(project_id: str, file_count: int, total_bytes: int) -> bool:
    now = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        cur = conn.execute(
            "UPDATE projects SET updated_at = ?, file_count = ?, total_bytes = ? WHERE id = ?",
            (now, file_count, total_bytes, project_id),
        )
    return cur.rowcount > 0


def delete_project_record(project_id: str) -> bool:
    with _db() as conn:
        cur = conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
    return cur.rowcount > 0


def save_opencode_session(session_id: str, project_id: str, title: str) -> dict[str, str]:
    created_at = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        conn.execute(
            "INSERT INTO opencode_sessions (id, project_id, title, created_at) VALUES (?, ?, ?, ?)",
            (session_id, project_id, title[:200], created_at),
        )
    return {
        "id": session_id,
        "project_id": project_id,
        "title": title[:200],
        "created_at": created_at,
    }


def get_opencode_session(session_id: str) -> Optional[dict[str, str]]:
    with _db() as conn:
        row = conn.execute(
            "SELECT id, project_id, title, created_at FROM opencode_sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
    return dict(row) if row else None


def list_opencode_sessions(project_id: str) -> list[dict[str, str]]:
    with _db() as conn:
        rows = conn.execute(
            """
            SELECT id, project_id, title, created_at
            FROM opencode_sessions WHERE project_id = ? ORDER BY created_at DESC LIMIT 50
            """,
            (project_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def create_project_patch(
    patch_id: str,
    project_id: str,
    finding_id: Optional[int],
    file_path: str,
    original_content: str,
    proposed_content: str,
    diff: str,
    explanation: str,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO project_patches (
                id, project_id, finding_id, file_path, original_content,
                proposed_content, diff, explanation, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
            """,
            (
                patch_id,
                project_id,
                finding_id,
                file_path,
                original_content,
                proposed_content,
                diff,
                explanation,
                now,
                now,
            ),
        )
    return get_project_patch(patch_id) or {}


def get_project_patch(patch_id: str) -> Optional[dict[str, Any]]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM project_patches WHERE id = ?", (patch_id,)).fetchone()
    return dict(row) if row else None


def list_project_patches(project_id: str) -> list[dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute(
            """
            SELECT id, project_id, finding_id, file_path, diff, explanation, status, created_at, updated_at
            FROM project_patches WHERE project_id = ? ORDER BY created_at DESC
            """,
            (project_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def update_project_patch_status(patch_id: str, expected: str, status: str) -> bool:
    now = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        cur = conn.execute(
            "UPDATE project_patches SET status = ?, updated_at = ? WHERE id = ? AND status = ?",
            (status, now, patch_id, expected),
        )
    return cur.rowcount > 0


def list_ai_role_assignments() -> dict[str, dict[str, str]]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT role, provider_type, base_url, model_id FROM ai_role_assignments"
        ).fetchall()
    return {
        row["role"]: {
            "provider_type": row["provider_type"],
            "base_url": row["base_url"],
            "model_id": row["model_id"],
        }
        for row in rows
    }


def save_ai_role_assignment(
    role: str,
    provider_type: str,
    base_url: str,
    model_id: str,
) -> dict[str, str]:
    now = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO ai_role_assignments (role, provider_type, base_url, model_id, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(role) DO UPDATE SET
                provider_type = excluded.provider_type,
                base_url = excluded.base_url,
                model_id = excluded.model_id,
                updated_at = excluded.updated_at
            """,
            (role, provider_type, base_url, model_id, now),
        )
    return {
        "role": role,
        "provider_type": provider_type,
        "base_url": base_url,
        "model_id": model_id,
    }


def delete_ai_role_assignment(role: str) -> bool:
    with _db() as conn:
        cur = conn.execute("DELETE FROM ai_role_assignments WHERE role = ?", (role,))
    return cur.rowcount > 0


def save_inference_event(
    provider_type: str,
    model_id: str,
    purpose: str,
    latency_ms: Optional[float],
    tokens_per_second: Optional[float],
    input_tokens: Optional[int],
    output_tokens: Optional[int],
    success: bool,
    error: str = "",
) -> int:
    created_at = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        cur = conn.execute(
            """
            INSERT INTO inference_events (
                provider_type, model_id, purpose, latency_ms, tokens_per_second,
                input_tokens, output_tokens, success, error, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                provider_type,
                model_id,
                purpose,
                latency_ms,
                tokens_per_second,
                input_tokens,
                output_tokens,
                1 if success else 0,
                error[:500],
                created_at,
            ),
        )
    return int(cur.lastrowid)


def get_inference_metrics(limit: int = 100) -> dict[str, Any]:
    with _db() as conn:
        rows = conn.execute(
            """
            SELECT id, provider_type, model_id, purpose, latency_ms, tokens_per_second,
                   input_tokens, output_tokens, success, error, created_at
            FROM inference_events ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    events = [dict(row) for row in rows]
    for event in events:
        event["success"] = bool(event["success"])
    successful = [event for event in events if event["success"]]
    latencies = [event["latency_ms"] for event in successful if event["latency_ms"] is not None]
    throughputs = [event["tokens_per_second"] for event in successful if event["tokens_per_second"] is not None]
    return {
        "events": events,
        "summary": {
            "requests": len(events),
            "successful": len(successful),
            "failed": len(events) - len(successful),
            "average_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
            "average_tokens_per_second": round(sum(throughputs) / len(throughputs), 1) if throughputs else None,
            "input_tokens": sum(event["input_tokens"] or 0 for event in events),
            "output_tokens": sum(event["output_tokens"] or 0 for event in events),
        },
    }


def save_model_benchmark(result: dict[str, Any]) -> dict[str, Any]:
    created_at = datetime.now(timezone.utc).isoformat()
    with _db() as conn:
        cur = conn.execute(
            "INSERT INTO model_benchmarks (provider_type, model_id, result_json, created_at) VALUES (?, ?, ?, ?)",
            (
                result["provider_type"],
                result["model_id"],
                json.dumps(result),
                created_at,
            ),
        )
    return {"id": int(cur.lastrowid), "created_at": created_at, **result}


def list_model_benchmarks(limit: int = 30) -> list[dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, result_json, created_at FROM model_benchmarks ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {"id": row["id"], "created_at": row["created_at"], **json.loads(row["result_json"])}
        for row in rows
    ]
