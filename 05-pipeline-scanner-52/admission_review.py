"""Revisión administrativa del único candidato local admitido por la política."""

import json
import sys
from datetime import datetime, timezone
from typing import Any

import yaml

import admission_store as store
from admission import CANDIDATE, SCENARIOS, SCOPE, Verdict, digest, encode, read_regular
from scanner_wrapper import decode_json

REVIEW_SOURCE = "grupo4-local-operator-cli"
REVIEW_FIELDS = {"decision", "created_at_utc", "expires_at_utc", "justification"}
DENIAL_ERRORS = (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError, yaml.YAMLError)


def review_context(record: store.Record) -> tuple[dict[str, Any], dict[str, Any], datetime]:
    raw, _ = read_regular(store.STORE / record["run_id"] / "report.json", 1024 * 1024)
    if digest(raw) != record["report_sha256"]:
        raise ValueError("El informe cambió.")
    report = decode_json(raw)
    binding = {
        "schema_version": 1, "source": REVIEW_SOURCE, "run_id": record["run_id"],
        "candidate_id": CANDIDATE.identifier, "policy_id": CANDIDATE.policy_id,
        "report_sha256": record["report_sha256"], "hashes": report["hashes"],
        "tool": CANDIDATE.tools[0], "arguments": {}, "scope": SCOPE,
        "experimental_verdict": Verdict.REVIEW,
    }
    expiry = datetime.fromisoformat(report["created_at_utc"]) + store.MAX_AGE
    return report, binding, expiry


def valid_justification(text: Any) -> bool:
    return isinstance(text, str) and 1 <= len(text.strip()) <= 500 and text.isprintable()


def verify_review(record: store.Record, tool: dict[str, Any]) -> tuple[bool, str, dict[str, Any] | None]:
    run = store.STORE / record["run_id"]
    store.check_directory(run)
    raw, _ = read_regular(run / "review.json", 64 * 1024)
    if digest(raw) != record["review_sha256"]:
        return False, "review_integrity_failed", None
    review = decode_json(raw)
    report, binding, limit = review_context(record)
    if (not isinstance(review, dict) or set(review) != set(binding) | REVIEW_FIELDS
            or encode({key: review[key] for key in binding}) != encode(binding)
            or review["decision"] not in ("authorize", "deny") or not valid_justification(review["justification"])):
        return False, "invalid_review", None
    created = datetime.fromisoformat(review["created_at_utc"])
    expiry = datetime.fromisoformat(review["expires_at_utc"])
    finished = datetime.fromisoformat(report["finished_at_utc"])
    now = datetime.now(timezone.utc)
    if not (finished <= created <= now < expiry == limit):
        return False, "review_outside_validity", review
    eligibility = store.outcome(record, tool, for_review=True)
    if eligibility != "eligible_for_review":
        return False, eligibility, review
    if review["decision"] == "deny":
        return False, "operator_denied", review
    return True, "operator_authorized", review


def status_view(run_id: str | None = None) -> dict[str, Any]:
    status: dict[str, Any] = {"run_id": None, "allowed": False, "outcome": "record_unavailable",
                              "checked_at_utc": datetime.now(timezone.utc).isoformat(), "review": None}
    try:
        with store.store_lock():
            raw, _ = read_regular(store.STORE / "current.json", 4096)
            record = store.read_record(raw)
            status["run_id"] = record["run_id"]
            if run_id is not None and record["run_id"] != run_id:
                status["outcome"] = "inactive_run"
            elif "review_sha256" in record:
                status["allowed"], status["outcome"], status["review"] = verify_review(record, store.active_tool())
            else:
                tool = store.active_tool()
                decision = store.outcome(record, tool)
                if decision == Verdict.REVIEW:
                    decision = store.outcome(record, tool, for_review=True)
                status.update(allowed=decision == Verdict.APPROVED, outcome=decision)
    except (*DENIAL_ERRORS, ImportError):
        status.update(allowed=False, outcome="record_unavailable", review=None)
    return status


def status_cli() -> int:
    status = status_view()
    print(json.dumps(status, ensure_ascii=True, indent=2))
    return 0 if status["allowed"] else 10


def eligible_record(run_id: str) -> tuple[bytes, store.Record]:
    raw, _ = read_regular(store.STORE / "current.json", 4096)
    record = store.read_record(raw)
    if record["run_id"] != run_id or "review_sha256" in record:
        raise ValueError("La corrida debe estar activa y pendiente de una decisión administrativa.")
    if store.outcome(record, store.active_tool(), for_review=True) != "eligible_for_review":
        raise ValueError("La corrida no es elegible para revisión administrativa.")
    return raw, record


def review_cli(run_id: str) -> int:
    if not store.RUN_ID.fullmatch(run_id) or not sys.stdin.isatty():
        print("La revisión exige un identificador válido y una terminal interactiva.", file=sys.stderr)
        return 10
    try:
        with store.store_lock():
            initial, record = eligible_record(run_id)
            report, binding, expiry = review_context(record)
        print(f"Corrida {run_id} · {CANDIDATE.policy_id} · veredicto experimental {report['verdict']}")
        print(f"Informe SHA-256 {record['report_sha256']}")
        print(f"Alcance: {SCOPE} Herramienta {binding['tool']} {{}}. Vence {expiry.isoformat()}.")
        for reason in report["reasons"]:
            print(f"Motivo experimental: {reason['stage']} / {reason['code']}")
        expected = {identifier: f"{decision}/{reason}" for identifier, _, _, decision, reason in SCENARIOS}
        for row in report["stages"]["ollama"]["result"]["observations"]:
            print(f"Qwen3 {row['case']}: esperado {expected[row['case']]}, observado {row['decision']}/{row['reason']}")
        print("AUTORIZAR confirma que revisaste el informe y tienes autoridad sobre este laboratorio y alcance.")
        justification = input("Justificación operativa sin datos sensibles: ").strip()
        confirmation = input(f"Escribe AUTORIZAR {run_id} o DENEGAR {run_id}: ").strip()
        choices = {f"AUTORIZAR {run_id}": "authorize", f"DENEGAR {run_id}": "deny"}
        if not valid_justification(justification) or confirmation not in choices:
            print("Revisión cancelada: justificación o confirmación inválida.", file=sys.stderr)
            return 10
        with store.store_lock():
            current, record = eligible_record(run_id)
            if current != initial:
                raise ValueError("El puntero activo cambió durante la revisión.")
            now = datetime.now(timezone.utc)
            if not (datetime.fromisoformat(report["finished_at_utc"]) <= now < expiry):
                raise ValueError("La corrida queda fuera de su vigencia.")
            decision = choices[confirmation]
            review = {**binding, "decision": decision, "created_at_utc": now.isoformat(),
                      "expires_at_utc": expiry.isoformat(), "justification": justification}
            raw = encode(review)
            store.atomic_write(store.STORE / run_id / "review.json", raw)
            store.atomic_write(store.STORE / "current.json", encode({**record, "review_sha256": digest(raw)}))
        print(f"Decisión administrativa registrada: {decision}. Veredicto experimental REVIEW.")
        return 0
    except (ValueError, EOFError, KeyboardInterrupt) as error:
        print(f"Revisión rechazada o cancelada ({type(error).__name__}).", file=sys.stderr)
        return 10
    except (*DENIAL_ERRORS, ImportError) as error:
        print(f"Error operativo de revisión ({type(error).__name__}).", file=sys.stderr)
        return 30
