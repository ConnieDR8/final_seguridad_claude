"""Publicación atómica y verificación del registro local de admisión MCP."""

import os
import re
import sys
from collections.abc import Callable
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, BinaryIO, Iterator, NotRequired, TypedDict

import yaml

from admission import (
    CANDIDATE, COMPONENT, LAB, SCHEMA_VERSION, STAGES, Report, Verdict, association,
    candidate_snapshot, decide, digest, encode, evaluate, guarded_directory, identity, read_regular,
    semantic_review_only,
)
from scanner_wrapper import decode_json

STORE = COMPONENT / "admission-evidence"
MAX_AGE = timedelta(hours=24)
EXIT_CODES = {Verdict.APPROVED: 0, Verdict.REVIEW: 10, Verdict.BLOCKED: 20}
RUN_ID = re.compile(r"[a-f0-9]{32}")
SHA256 = re.compile(r"[a-f0-9]{64}")


class Record(TypedDict):
    schema_version: int
    source: str
    run_id: str
    report_sha256: str
    review_sha256: NotRequired[str]


def check_directory(path: Path) -> None:
    info = guarded_directory(path)
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise ValueError("El directorio de admisión requiere un propietario y permisos confiables.")


def lock_store(lock: BinaryIO) -> None:
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)


@contextmanager
def store_lock(*, create: bool = False) -> Iterator[None]:
    if create:
        guarded_directory(STORE.parent)
        STORE.mkdir(mode=0o700, exist_ok=True)
    check_directory(STORE)
    lock_path = STORE / ".writer.lock"
    if create:
        try:
            lock_path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            pass
    _, stamp = read_regular(lock_path, 0)
    with lock_path.open("rb+") as lock:
        if identity(os.fstat(lock.fileno())) != stamp[:-1]:
            raise ValueError("Cambió el archivo de control de escritura.")
        lock_store(lock)
        yield


def atomic_write(path: Path, data: bytes) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".admission-", suffix=".tmp", delete=False) as file:
            temporary = Path(file.name)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def read_record(raw: bytes) -> Record:
    record = decode_json(raw)
    if (not isinstance(record, dict) or set(record) - {"review_sha256"} != Record.__required_keys__
            or type(record["schema_version"]) is not int or record["schema_version"] != SCHEMA_VERSION
            or record["source"] != "grupo4-local-admission-cli"
            or not isinstance(record["run_id"], str) or not RUN_ID.fullmatch(record["run_id"])
            or not isinstance(record["report_sha256"], str) or not SHA256.fullmatch(record["report_sha256"])
            or ("review_sha256" in record and (not isinstance(record["review_sha256"], str)
                                                or not SHA256.fullmatch(record["review_sha256"])))):
        raise ValueError("Registro de admisión incompatible.")
    return record


def outcome(record: Record, tool: dict[str, Any], *, for_review: bool = False) -> str:
    run = STORE / record["run_id"]
    check_directory(run)
    raw, _ = read_regular(run / "report.json", 1024 * 1024)
    if digest(raw) != record["report_sha256"]:
        return "report_integrity_failed"
    report = decode_json(raw)
    if (not isinstance(report, dict) or set(report) != Report.__required_keys__
            or type(report["schema_version"]) is not int or report["schema_version"] != SCHEMA_VERSION
            or report["run_id"] != record["run_id"] or report["policy_id"] != CANDIDATE.policy_id
            or report["candidate_id"] != CANDIDATE.identifier or report["association"] != association()):
        return "incompatible_report"
    if report["verdict"] == Verdict.BLOCKED or (report["verdict"] == Verdict.REVIEW and not for_review):
        return report["verdict"]
    expected_verdict = Verdict.REVIEW if for_review else Verdict.APPROVED
    if report["verdict"] != expected_verdict:
        return "invalid_verdict"
    created = datetime.fromisoformat(report["created_at_utc"])
    finished = datetime.fromisoformat(report["finished_at_utc"])
    now = datetime.now(timezone.utc)
    if not (now - MAX_AGE <= created <= finished <= now):
        return "stale_report"
    stages = report["stages"]
    if (not isinstance(stages, dict) or set(stages) != set(STAGES) or report["execution_order"] != list(STAGES)
            or any(not isinstance(stage, dict) or set(stage) != {"status", "duration_seconds", "result"}
                   or stage["status"] != "completed" or not isinstance(stage["result"], dict)
                   or type(stage["duration_seconds"]) not in {float, int} or stage["duration_seconds"] < 0
                   for stage in stages.values())):
        return "incomplete_report"
    snapshot = candidate_snapshot(tool)
    if (report["hashes"] != snapshot.hashes or stages["integrity"]["result"] != {"hashes_after": snapshot.hashes}
            or stages["input"]["result"] != {"tools": list(CANDIDATE.tools)}):
        return "inputs_changed"
    verdict, reasons = decide(stages, snapshot.hashes)
    if (verdict != expected_verdict or reasons != report["reasons"]
            or stages["policy"]["result"] != {"verdict": verdict, "reasons": reasons}):
        return "policy_verification_failed"
    if for_review:
        return "eligible_for_review" if semantic_review_only(stages, reasons) else "ineligible_for_review"
    return Verdict.APPROVED


def check_access(tool: dict[str, Any]) -> bool:
    try:
        with store_lock():
            active = STORE / "current.json"
            before, stamp = read_regular(active, 4096)
            record = read_record(before)
            if "review_sha256" in record:
                from admission_review import verify_review

                allowed, _, _ = verify_review(record, tool)
            else:
                allowed = outcome(record, tool) == Verdict.APPROVED
            if not allowed:
                return False
            return read_regular(active, 4096) == (before, stamp)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError, yaml.YAMLError):
        return False


def active_tool() -> dict[str, Any]:
    sys.path.insert(0, str(LAB))
    try:
        from mcp_server import describe_tool, make_tool

        return describe_tool(make_tool())
    finally:
        sys.path.remove(str(LAB))


def run_cli(timeout: float, *, completed: Callable[[Path], None] | None = None) -> int:
    try:
        from admission_visuals import print_progress, write_visuals

        with store_lock(create=True):
            active = STORE / "current.json"
            try:
                atomic_write(active, encode({"schema_version": SCHEMA_VERSION, "status": "evaluating"}))
            except OSError:
                # Si falla la sustitución, intenta revocar el puntero sin tocar el informe.
                active.unlink(missing_ok=True)
                raise
            tool = active_tool()
            print(f"Candidato {CANDIDATE.identifier}", file=sys.stderr, flush=True)
            report = evaluate(tool, timeout, progress=print_progress)
            run = STORE / report["run_id"]
            run.mkdir(mode=0o700)
            raw = encode(report)
            atomic_write(run / "report.json", raw)
            record = Record(schema_version=SCHEMA_VERSION, source="grupo4-local-admission-cli",
                            run_id=report["run_id"], report_sha256=digest(raw))
            started = datetime.now(timezone.utc)
            print_progress("mcp_access", None)
            gate = outcome(record, tool)
            access = {
                "run_id": report["run_id"], "candidate_id": report["candidate_id"], "stage": "mcp_access",
                "position": len(report["execution_order"]) + 1,
                "checked_at_utc": started.isoformat(),
                "duration_seconds": (datetime.now(timezone.utc) - started).total_seconds(),
                "outcome": gate, "allowed": gate == Verdict.APPROVED,
                "report_sha256": record["report_sha256"], "http_engine_invoked": False,
            }
            atomic_write(run / "access.json", encode(access))
            print_progress("mcp_access", {"status": "allowed" if access["allowed"] else "denied",
                                         "duration_seconds": access["duration_seconds"],
                                         "result": {"outcome": gate}})
            if gate != report["verdict"]:
                raise ValueError("El control de admisión no confirmó el veredicto publicado.")
            write_visuals(run, report, access)
            atomic_write(active, encode(record))
        if completed:
            completed(run)
        print(f"{report['verdict']} {run.relative_to(COMPONENT).as_posix()}")
        return EXIT_CODES[report["verdict"]]
    except Exception as error:
        print(f"Error operativo de admisión ({type(error).__name__}).", file=sys.stderr)
        return 30
