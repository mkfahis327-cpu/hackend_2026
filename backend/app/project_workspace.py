"""Safe storage and file operations for user-managed source project copies."""
from __future__ import annotations

import io
import difflib
import os
import re
import shutil
import stat
import tempfile
import threading
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Iterable

from .database import (
    create_project_patch as save_project_patch,
    delete_project_record,
    get_db_path,
    get_project,
    get_project_patch,
    list_project_patches as load_project_patches,
    save_project_record,
    update_project_patch_status,
    update_project_record,
)
from .models import ProjectFileItem
from .software_scanner import ALLOWED_EXTENSIONS, MANIFEST_NAMES, MAX_ARCHIVE_BYTES


MAX_PROJECT_FILES = 50
MAX_PROJECT_FILE_BYTES = 1 * 1024 * 1024
MAX_PROJECT_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 500
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 10 * 1024 * 1024
PROJECT_ID_PATTERN = re.compile(r"^project_[a-f0-9]{32}$")
_PATCH_LOCK = threading.RLock()


class ProjectConflictError(Exception):
    """Raised when a patch is stale or no longer in the expected state."""


def project_root() -> Path:
    configured = os.getenv("HACKEND_PROJECTS_DIR")
    if configured:
        root = Path(configured).expanduser().resolve()
    elif os.getenv("HACKEND_DB"):
        root = get_db_path().expanduser().resolve().parent / "projects"
    else:
        local_app_data = os.getenv("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else Path.home() / ".local" / "share"
        root = base / "Hackend" / "projects"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def validate_project_id(project_id: str) -> str:
    if not PROJECT_ID_PATTERN.fullmatch(project_id):
        raise ValueError("Invalid project ID.")
    return project_id


def project_directory(project_id: str) -> Path:
    safe_id = validate_project_id(project_id)
    root = project_root()
    candidate = root / safe_id
    if candidate.is_symlink():
        raise ValueError("Managed project directories cannot be symbolic links.")
    directory = candidate.resolve()
    if directory.parent != root:
        raise ValueError("Project path is outside the managed workspace.")
    return directory


def safe_relative_path(raw_path: str) -> PurePosixPath:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise ValueError("Project file path must be a non-empty relative POSIX path.")
    path = PurePosixPath(raw_path)
    if (
        path.is_absolute()
        or not path.parts
        or ".." in path.parts
        or any(":" in part for part in path.parts)
        or any(part in {"", "."} for part in path.parts)
    ):
        raise ValueError("Project file path must stay inside the managed project.")
    return path


def _is_supported_source(path: PurePosixPath) -> bool:
    return path.suffix.lower() in ALLOWED_EXTENSIONS or path.name in MANIFEST_NAMES or path.name.lower() == ".env"


def _validated_files(files: Iterable[ProjectFileItem]) -> tuple[list[tuple[str, str]], int]:
    normalized: list[tuple[str, str]] = []
    seen: set[str] = set()
    total_bytes = 0
    for item in files:
        path = safe_relative_path(item.filename)
        if not _is_supported_source(path):
            raise ValueError(f"Unsupported source file type: {item.filename}")
        normalized_path = path.as_posix()
        dedupe_key = normalized_path.casefold()
        if dedupe_key in seen:
            raise ValueError(f"Duplicate project file path: {normalized_path}")
        seen.add(dedupe_key)
        encoded = item.code.encode("utf-8")
        if not item.code.strip():
            raise ValueError(f"Empty source files cannot be added: {normalized_path}")
        if len(encoded) > MAX_PROJECT_FILE_BYTES:
            raise ValueError(f"Project file exceeds the 1 MB per-file limit: {normalized_path}")
        total_bytes += len(encoded)
        if total_bytes > MAX_PROJECT_BYTES:
            raise ValueError("Project source files exceed the 5 MB combined limit.")
        normalized.append((normalized_path, item.code))
        if len(normalized) > MAX_PROJECT_FILES:
            raise ValueError("A project may contain no more than 50 supported source files.")
    if not normalized:
        raise ValueError("The upload does not contain supported source files.")
    return normalized, total_bytes


def _write_project_files(directory: Path, files: list[tuple[str, str]]) -> None:
    root = directory.resolve()
    for relative_name, content in files:
        relative = safe_relative_path(relative_name)
        destination = directory.joinpath(*relative.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        resolved_parent = destination.parent.resolve()
        if not resolved_parent.is_relative_to(root):
            raise ValueError("Project file path resolves outside the managed workspace.")
        destination.write_text(content, encoding="utf-8", newline="")


def create_project(name: str, files: Iterable[ProjectFileItem]) -> dict[str, object]:
    if not name.strip() or len(name.strip()) > 120:
        raise ValueError("Project name must contain 1 to 120 characters.")
    normalized, total_bytes = _validated_files(files)
    root = project_root()
    project_id = f"project_{uuid.uuid4().hex}"
    staging = Path(tempfile.mkdtemp(prefix=".upload-", dir=root))
    destination = project_directory(project_id)
    try:
        _write_project_files(staging, normalized)
        staging.replace(destination)
        return save_project_record(project_id, name.strip(), len(normalized), total_bytes)
    except Exception:
        if staging.exists():
            shutil.rmtree(staging)
        if destination.exists():
            shutil.rmtree(destination)
        raise


def project_files(project_id: str) -> list[dict[str, object]]:
    record = get_project(project_id)
    if not record:
        raise FileNotFoundError("Project not found.")
    directory = project_directory(project_id)
    if not directory.is_dir():
        raise FileNotFoundError("Project workspace files are missing.")
    root = directory.resolve()
    result: list[dict[str, object]] = []
    for path in directory.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        resolved = path.resolve()
        if not resolved.is_relative_to(root):
            continue
        relative = path.relative_to(directory).as_posix()
        result.append({"path": relative, "size": path.stat().st_size})
    return sorted(result, key=lambda item: str(item["path"]).casefold())


def read_project_file(project_id: str, raw_path: str) -> dict[str, object]:
    record = get_project(project_id)
    if not record:
        raise FileNotFoundError("Project not found.")
    relative = safe_relative_path(raw_path)
    directory = project_directory(project_id)
    target = directory.joinpath(*relative.parts)
    if target.is_symlink() or not target.is_file():
        raise FileNotFoundError("Project file was not found.")
    resolved = target.resolve()
    if not resolved.is_relative_to(directory.resolve()):
        raise ValueError("Project file path resolves outside the managed workspace.")
    data = resolved.read_bytes()
    if len(data) > MAX_PROJECT_FILE_BYTES:
        raise ValueError("Project file exceeds the 1 MB inspection limit.")
    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Project file is not valid UTF-8 text.") from exc
    return {"path": relative.as_posix(), "content": content, "size": len(data)}


def source_files_for_scan(project_id: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for item in project_files(project_id):
        filename = str(item["path"])
        if not _is_supported_source(safe_relative_path(filename)):
            continue
        data = read_project_file(project_id, filename)
        results.append((filename, str(data["content"])))
    if not results:
        raise ValueError("Project contains no supported source files to scan.")
    return results


def create_project_from_zip(name: str, filename: str, data: bytes) -> dict[str, object]:
    if not filename.lower().endswith(".zip"):
        raise ValueError("Upload a .zip source-code archive.")
    if not data or len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Archive must be between 1 byte and 20 MB.")
    extracted: list[ProjectFileItem] = []
    seen: set[str] = set()
    total_uncompressed = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ValueError("Archive contains more than 500 entries.")
            if sum(info.file_size for info in infos) > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                raise ValueError("Archive exceeds the 10 MB uncompressed project limit.")
            for info in infos:
                relative = safe_relative_path(info.filename)
                if info.is_dir():
                    continue
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ValueError(f"Symbolic links are not allowed in project archives: {info.filename}")
                if info.flag_bits & 0x1:
                    raise ValueError(f"Encrypted project archive entries are not supported: {info.filename}")
                if not _is_supported_source(relative):
                    continue
                key = relative.as_posix().casefold()
                if key in seen:
                    raise ValueError(f"Archive contains duplicate project paths: {relative.as_posix()}")
                seen.add(key)
                if info.file_size > MAX_PROJECT_FILE_BYTES:
                    raise ValueError(f"Archive file exceeds the 1 MB per-file limit: {relative.as_posix()}")
                with archive.open(info) as source:
                    content_bytes = source.read(MAX_PROJECT_FILE_BYTES + 1)
                if len(content_bytes) > MAX_PROJECT_FILE_BYTES:
                    raise ValueError(f"Archive file exceeds the 1 MB per-file limit: {relative.as_posix()}")
                total_uncompressed += len(content_bytes)
                if total_uncompressed > MAX_PROJECT_BYTES:
                    raise ValueError("Supported project files exceed the 5 MB combined limit.")
                try:
                    content = content_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise ValueError(f"Project source file is not valid UTF-8 text: {relative.as_posix()}") from exc
                if content.strip():
                    extracted.append(ProjectFileItem(filename=relative.as_posix(), code=content))
    except (zipfile.BadZipFile, EOFError, RuntimeError) as exc:
        raise ValueError("The uploaded file is not a valid, unencrypted ZIP archive.") from exc
    if not extracted:
        raise ValueError("The archive contains no supported non-empty source files.")
    return create_project(name, extracted)


def write_project_file(project_id: str, raw_path: str, content: str) -> None:
    relative = safe_relative_path(raw_path)
    directory = project_directory(project_id)
    target = directory.joinpath(*relative.parts)
    if target.is_symlink() or not target.is_file():
        raise FileNotFoundError("Patch target was not found in the managed project.")
    resolved = target.resolve()
    if not resolved.is_relative_to(directory.resolve()):
        raise ValueError("Patch target resolves outside the managed project.")
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_PROJECT_FILE_BYTES:
        raise ValueError("Patched project file exceeds the 1 MB per-file limit.")
    parent = resolved.parent
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="", dir=parent, delete=False) as temp:
        temp.write(content)
        temp_path = Path(temp.name)
    try:
        os.replace(temp_path, resolved)
    finally:
        if temp_path.exists():
            temp_path.unlink()
    files = project_files(project_id)
    update_project_record(project_id, len(files), sum(int(item["size"]) for item in files))


def delete_project_workspace(project_id: str) -> None:
    directory = project_directory(project_id)
    if directory.exists():
        if directory.is_symlink() or directory.parent.resolve() != project_root():
            raise ValueError("Refusing to delete a path outside the managed project root.")
        shutil.rmtree(directory)
    if not delete_project_record(project_id):
        raise FileNotFoundError("Project not found.")


def create_reviewable_patch(
    project_id: str,
    file_path: str,
    original_content: str,
    proposed_content: str,
    explanation: str,
    finding_id: int | None,
) -> dict[str, object]:
    validate_project_id(project_id)
    current = read_project_file(project_id, file_path)
    if current["content"] != original_content:
        raise ProjectConflictError("The project file changed since it was opened. Reload it before proposing a patch.")
    if original_content == proposed_content:
        raise ValueError("The proposed patch does not change the file.")
    diff = "".join(
        difflib.unified_diff(
            original_content.splitlines(keepends=True),
            proposed_content.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
    )
    if len(diff.encode("utf-8")) > 2 * MAX_PROJECT_FILE_BYTES:
        raise ValueError("Generated patch exceeds the 2 MB diff limit.")
    patch_id = f"patch_{uuid.uuid4().hex}"
    return save_project_patch(
        patch_id,
        project_id,
        finding_id,
        safe_relative_path(file_path).as_posix(),
        original_content,
        proposed_content,
        diff,
        explanation.strip(),
    )


def project_patches(project_id: str) -> list[dict[str, object]]:
    validate_project_id(project_id)
    if not get_project(project_id):
        raise FileNotFoundError("Project not found.")
    return load_project_patches(project_id)


def decide_project_patch(project_id: str, patch_id: str, decision: str) -> dict[str, object]:
    validate_project_id(project_id)
    with _PATCH_LOCK:
        patch = get_project_patch(patch_id)
        if not patch or patch["project_id"] != project_id:
            raise FileNotFoundError("Project patch was not found.")
        if decision == "reject":
            if patch["status"] != "pending":
                raise ProjectConflictError("Only a pending patch can be rejected.")
            if not update_project_patch_status(patch_id, "pending", "rejected"):
                raise ProjectConflictError("Patch status changed; reload the project and try again.")
        elif decision == "approve":
            if patch["status"] != "pending":
                raise ProjectConflictError("Only a pending patch can be approved.")
            current = read_project_file(project_id, patch["file_path"])
            if current["content"] != patch["original_content"]:
                raise ProjectConflictError("The project file changed after this patch was proposed.")
            try:
                write_project_file(project_id, patch["file_path"], patch["proposed_content"])
                if not update_project_patch_status(patch_id, "pending", "approved"):
                    raise ProjectConflictError("Patch status changed while applying; restoring the original file.")
            except Exception:
                current = read_project_file(project_id, patch["file_path"])
                if current["content"] == patch["proposed_content"]:
                    write_project_file(project_id, patch["file_path"], patch["original_content"])
                raise
        elif decision == "revert":
            if patch["status"] != "approved":
                raise ProjectConflictError("Only an approved patch can be reverted.")
            current = read_project_file(project_id, patch["file_path"])
            if current["content"] != patch["proposed_content"]:
                raise ProjectConflictError("The project file changed after approval; refusing to overwrite newer edits.")
            try:
                write_project_file(project_id, patch["file_path"], patch["original_content"])
                if not update_project_patch_status(patch_id, "approved", "reverted"):
                    raise ProjectConflictError("Patch status changed while reverting; restoring the approved content.")
            except Exception:
                current = read_project_file(project_id, patch["file_path"])
                if current["content"] == patch["original_content"]:
                    write_project_file(project_id, patch["file_path"], patch["proposed_content"])
                raise
        else:
            raise ValueError("Patch decision must be approve, reject, or revert.")
        updated = get_project_patch(patch_id)
        if not updated:
            raise FileNotFoundError("Project patch was not found after its status update.")
        return updated
