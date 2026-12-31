"""Unified static source-code, ZIP archive, and Vulnerability Lab scanner.

Combines the bounded in-memory ZIP inspection rules from Hackend_26 / VulnAI
and the interactive deterministic Vulnerability Lab targets and rules.
Never extracts archives to disk or executes uploaded source code.
"""
from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import PurePosixPath
from typing import Any


MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_FILES = 500
MAX_FILE_BYTES = 1 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 10 * 1024 * 1024

ALLOWED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".env", ".sh", ".ps1", ".bat", ".php",
    ".java", ".go", ".rs", ".rb", ".cs", ".xml", ".properties",
    ".txt", ".gradle", ".sql",
}

MANIFEST_NAMES = {
    "requirements.txt", "pyproject.toml", "Pipfile", "Pipfile.lock",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Cargo.toml", "Cargo.lock", "go.mod", "Gemfile",
    "Gemfile.lock", "composer.json", "composer.lock",
}

STATIC_RULES: list[tuple[str, re.Pattern[str], str, str, str, str, str]] = [
    (
        "VULN-KEY-01",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "High",
        "Credential Management",
        "Private key material appears in source",
        "Private key block detected in source file.",
        "Remove private key material from source control, rotate the key, and store secrets in a vault.",
    ),
    (
        "VULN-AWS-01",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "High",
        "Credential Management",
        "Possible AWS access key embedded in source",
        "AWS access key ID prefix (AKIA...) found in source.",
        "Revoke and rotate the key and use scoped IAM roles or temporary credentials.",
    ),
    (
        "VULN-SECRET-01",
        re.compile(r"(?i)(?:api[_-]?key|secret|password|access[_-]?token|fallback|jwt[_-]?secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
        "High",
        "Credential Management",
        "Possible hard-coded secret or credential literal",
        "A credential-like string literal is embedded directly in source code.",
        "Load secrets exclusively from environment variables or a secret manager and fail closed when missing.",
    ),
    (
        "VULN-SQL-01",
        re.compile(r"[\"']\s*(?:SELECT|INSERT|UPDATE|DELETE)\s+.+\+\s*\w+", re.I),
        "Critical",
        "Database Input Handling",
        "String-concatenated SQL query",
        "Variables appear concatenated directly into a SQL statement, risking SQL injection.",
        "Use parameterized queries or prepared statements with bound parameters.",
    ),
    (
        "VULN-CMD-01",
        re.compile(r"\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{"),
        "Critical",
        "Command Execution",
        "Interpolated shell command execution",
        "Template interpolation inside a shell command execution call can permit command injection.",
        "Use execFile/spawn with shell disabled and pass validated arguments as an array.",
    ),
    (
        "VULN-SHELL-01",
        re.compile(r"\bshell\s*=\s*True\b"),
        "Medium",
        "Command Execution",
        "Subprocess call invokes system shell (shell=True)",
        "Invoking subprocess with shell=True increases command-injection exposure if arguments vary.",
        "Use argument lists with shell=False and validate inputs.",
    ),
    (
        "VULN-EVAL-01",
        re.compile(r"\b(?:eval|exec)\s*\("),
        "Medium",
        "Dynamic Execution",
        "Dynamic code execution call detected",
        "Calling eval() or exec() can execute arbitrary code if untrusted input reaches it.",
        "Replace dynamic evaluation with safe parsers and explicit dispatch tables.",
    ),
    (
        "VULN-TLS-01",
        re.compile(r"(?i)\bverify\s*=\s*False\b"),
        "High",
        "Transport Security",
        "TLS certificate verification disabled (verify=False)",
        "Disabling certificate verification exposes connections to MITM interception.",
        "Enable TLS verification and configure an appropriate CA bundle.",
    ),
    (
        "VULN-PICKLE-01",
        re.compile(r"\bpickle\.(?:loads|load)\s*\("),
        "High",
        "Unsafe Deserialization",
        "Python pickle deserialization detected",
        "Deserializing untrusted pickle payloads allows arbitrary code execution.",
        "Use JSON or another schema-validated, non-executable serialization format.",
    ),
    (
        "VULN-YAML-01",
        re.compile(r"\byaml\.load\s*\("),
        "Medium",
        "Unsafe Deserialization",
        "Unrestricted yaml.load() call detected",
        "yaml.load() without SafeLoader can construct unsafe Python objects.",
        "Replace yaml.load() with yaml.safe_load() for untrusted inputs.",
    ),
    (
        "VULN-HTML-01",
        re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*="),
        "High",
        "Unsafe Markup Rendering",
        "Raw HTML injection sink detected",
        "Rendering unsanitized HTML strings bypasses framework escaping and enables XSS.",
        "Use standard JSX text bindings or sanitize with a vetted HTML sanitizer like DOMPurify.",
    ),
    (
        "VULN-REDIRECT-01",
        re.compile(r"window\.location\.href\s*=\s*[a-zA-Z_$]"),
        "Medium",
        "URL Validation",
        "Unvalidated dynamic browser redirect",
        "Assigning a dynamic variable to window.location.href may permit unsafe schemes or open redirects.",
        "Validate URL scheme (https/http) and restrict redirect targets to an explicit allowlist.",
    ),
    (
        "VULN-PATH-01",
        re.compile(r"path\.join\([^)]*\)\s*;?"),
        "High",
        "File Access",
        "Unchecked path.join before file operation",
        "Joining unvalidated filenames without resolving and checking directory boundaries risks path traversal.",
        "Normalize via path.resolve and confirm the path starts with baseDir + path.sep.",
    ),
    (
        "VULN-HASH-01",
        re.compile(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)", re.I),
        "High",
        "Cryptography",
        "Weak digest algorithm (MD5/SHA-1) detected",
        "Fast general-purpose digests like MD5/SHA-1 are unsafe for credentials or security tokens.",
        "Use Argon2id, scrypt, or bcrypt for passwords, and SHA-256+ where digests are appropriate.",
    ),
    (
        "VULN-RAND-01",
        re.compile(r"Math\.random\s*\(\s*\)"),
        "Medium",
        "Cryptography",
        "Predictable PRNG (Math.random) detected",
        "Math.random() is not cryptographically secure and should not generate tokens or secrets.",
        "Use crypto.randomBytes(), crypto.randomUUID(), or Python's secrets module.",
    ),
]


VULNERABILITY_LAB_TARGETS: list[dict[str, Any]] = [
    {
        "id": "lab-auth-query",
        "name": "Login Query Handler",
        "filename": "demo_lab/auth_handler.ts",
        "language": "typescript",
        "category": "Database Input Handling",
        "difficulty": "Beginner",
        "description": "Intentionally vulnerable authentication snippet demonstrating unparameterized SQL query construction and a hardcoded fallback signing secret.",
        "expected_issue_count": 2,
        "code": """import db from './mockDb';

const JWT_FALLBACK = "sk-demo-hardcoded-signing-key-9921";

export async function findUserAccount(username: string, password: string) {
  // Vulnerable: user input concatenated directly into SQL string
  const query = "SELECT id, username, role FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
  const rows = await db.execute(query);
  return rows[0] ?? null;
}

export function getTokenSecret() {
  return process.env.SESSION_SECRET || JWT_FALLBACK;
}""",
    },
    {
        "id": "lab-report-preview",
        "name": "Report HTML Renderer",
        "filename": "demo_lab/report_renderer.tsx",
        "language": "tsx",
        "category": "Unsafe Markup Rendering",
        "difficulty": "Beginner",
        "description": "Demonstrates rendering untrusted comment markup directly into the DOM and constructing an unvalidated redirect link.",
        "expected_issue_count": 2,
        "code": """export function LegacyCommentCard({ author, commentHtml, profileUrl }: {
  author: string;
  commentHtml: string;
  profileUrl: string;
}) {
  return (
    <article>
      <a href={profileUrl} onClick={() => { window.location.href = profileUrl; }}>
        {author}
      </a>
      <div dangerouslySetInnerHTML={{ __html: commentHtml }} />
    </article>
  );
}""",
    },
    {
        "id": "lab-file-export",
        "name": "Archive Exporter Route",
        "filename": "demo_lab/export_route.ts",
        "language": "typescript",
        "category": "File Access & Command Safety",
        "difficulty": "Intermediate",
        "description": "Demonstrates joining an unvalidated request filename directly to disk paths and invoking a shell command with interpolated arguments.",
        "expected_issue_count": 2,
        "code": """import { exec } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export function exportUserArchive(baseDir: string, requestedFile: string, res: { send: (v: string) => void }) {
  // Vulnerable: missing path.resolve + boundary verification
  const targetPath = path.join(baseDir, requestedFile);
  if (fs.existsSync(targetPath)) {
    const content = fs.readFileSync(targetPath, 'utf8');
    res.send(content);
    return;
  }

  // Vulnerable: interpolated shell invocation
  exec(`tar -czf /tmp/export.tgz ${requestedFile}`, () => {
    res.send('Export queued');
  });
}""",
    },
    {
        "id": "lab-token-verify",
        "name": "Password Verification Utility",
        "filename": "demo_lab/password_utils.ts",
        "language": "typescript",
        "category": "Cryptography & Randomness",
        "difficulty": "Advanced",
        "description": "Demonstrates fast unsalted digest hashing for credentials and predictable pseudo-random token generation.",
        "expected_issue_count": 2,
        "code": """import crypto from 'node:crypto';

export function hashPasswordLegacy(password: string): string {
  return crypto.createHash('md5').update(password).digest('hex');
}

export function generateResetCode(): string {
  return Math.random().toString(36).slice(2, 10);
}""",
    },
]


def _safe_member_name(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in name


def scan_code_text(
    filename: str,
    code: str,
    source_label: str = "Static analysis",
) -> list[dict[str, Any]]:
    """Run deterministic line-by-line static rules against a source string."""
    findings: list[dict[str, Any]] = []
    matched_rules: set[str] = set()
    lines = code.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("#"):
            continue
        for rule_id, pattern, severity, category, title, detail, fix in STATIC_RULES:
            if rule_id in matched_rules:
                continue
            if pattern.search(line):
                matched_rules.add(rule_id)
                findings.append(
                    {
                        "rule_id": rule_id,
                        "title": title,
                        "category": category,
                        "severity": severity,
                        "source": source_label,
                        "asset": filename,
                        "line_number": idx,
                        "detail": detail,
                        "fix": fix,
                        "evidence": stripped[:240],
                        "status": "Open",
                        "confidence": "Heuristic; manual review required",
                    }
                )
    return findings


def _parse_dependencies(filename: str, text: str) -> list[dict[str, Any]]:
    """Extract package names and pinned versions from requirements.txt or package.json."""
    deps: list[dict[str, Any]] = []
    lower_name = PurePosixPath(filename).name.lower()
    if lower_name == "requirements.txt":
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean or clean.startswith(("-", "git+", "http://", "https://")):
                continue
            m = re.match(r"^([a-zA-Z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=)?\s*([a-zA-Z0-9_.\-+]+)?", clean)
            if m:
                deps.append(
                    {
                        "name": m.group(1),
                        "version": m.group(2) if "==" in clean and m.group(2) else None,
                        "ecosystem": "PyPI",
                        "manifest": filename,
                    }
                )
    elif lower_name == "package.json":
        try:
            data = json.loads(text)
            for section in ("dependencies", "devDependencies"):
                block = data.get(section)
                if isinstance(block, dict):
                    for pkg_name, raw_ver in block.items():
                        ver_match = re.search(r"(\d+\.\d+\.\d+(?:[-+.\w]+)?)", str(raw_ver))
                        deps.append(
                            {
                                "name": str(pkg_name),
                                "version": ver_match.group(1) if ver_match else None,
                                "ecosystem": "npm",
                                "manifest": filename,
                            }
                        )
        except Exception:
            pass
    return deps[:40]


def scan_software_archive(filename: str, data: bytes) -> dict[str, Any]:
    """Perform bounded in-memory static analysis of an uploaded ZIP source archive."""
    if not filename.lower().endswith(".zip"):
        raise ValueError("Upload a .zip source-code archive. Executables are not run or analyzed.")
    if not data:
        raise ValueError("The uploaded archive is empty.")
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Archive exceeds the 20 MB upload limit.")

    findings: list[dict[str, Any]] = []
    manifests: list[dict[str, str]] = []
    parsed_dependencies: list[dict[str, Any]] = []
    scanned_files: list[str] = []
    total_size = 0

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError("The uploaded file is not a valid ZIP archive.") from exc

    with archive:
        entries = [item for item in archive.infolist() if not item.is_dir()]
        if len(entries) > MAX_FILES:
            raise ValueError(f"Archive contains too many files (maximum {MAX_FILES}).")

        for item in entries:
            if not _safe_member_name(item.filename):
                findings.append(
                    {
                        "rule_id": "unsafe-archive-path",
                        "title": "Unsafe archive path",
                        "category": "Archive Safety",
                        "severity": "High",
                        "source": "Archive",
                        "asset": item.filename,
                        "line_number": None,
                        "detail": "The archive contains an absolute or parent-directory traversal path.",
                        "fix": "Rebuild the ZIP using clean relative file paths.",
                        "evidence": item.filename[:200],
                        "status": "Open",
                        "confidence": "High",
                    }
                )
                continue
            if item.flag_bits & 0x1:
                continue

            path = PurePosixPath(item.filename)
            if path.suffix.lower() not in ALLOWED_EXTENSIONS and path.name not in MANIFEST_NAMES:
                continue
            if item.file_size > MAX_FILE_BYTES:
                findings.append(
                    {
                        "rule_id": "file-too-large",
                        "title": "File skipped because it exceeds the 1 MB per-file limit",
                        "category": "Archive Limits",
                        "severity": "Info",
                        "source": "Archive",
                        "asset": item.filename,
                        "line_number": None,
                        "detail": f"File size is {item.file_size} bytes; limit is {MAX_FILE_BYTES}.",
                        "fix": "Review oversized files manually or split generated bundles.",
                        "evidence": f"{item.file_size} bytes",
                        "status": "Open",
                        "confidence": "High",
                    }
                )
                continue

            total_size += item.file_size
            if total_size > MAX_TOTAL_UNCOMPRESSED:
                raise ValueError("Archive expands beyond the 10 MB total source inspection limit.")

            try:
                raw = archive.read(item)
            except (RuntimeError, zipfile.BadZipFile):
                continue

            text = raw.decode("utf-8", errors="replace")
            scanned_files.append(item.filename)
            if path.name in MANIFEST_NAMES:
                manifests.append({"file": item.filename, "type": path.name})
                parsed_dependencies.extend(_parse_dependencies(item.filename, text))

            findings.extend(scan_code_text(item.filename, text, source_label="Static analysis"))

    return {
        "scan_type": "software",
        "target": filename,
        "filename": filename,
        "scanned_files": scanned_files,
        "file_count": len(scanned_files),
        "dependency_manifests": manifests,
        "parsed_dependencies": parsed_dependencies[:60],
        "findings": findings,
        "limitations": [
            "Bounded static pattern matching only; never extracts or executes uploaded code.",
            "Binary files are skipped; dependency manifests can be checked on demand via OSV.dev in Findings.",
            "A clean result does not prove software is free of vulnerabilities.",
        ],
    }
