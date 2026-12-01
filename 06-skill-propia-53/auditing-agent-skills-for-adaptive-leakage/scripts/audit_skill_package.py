"""Auditoría estática de un paquete dentro de una raíz local autorizada."""

import argparse
import ast
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import yaml
from yaml.tokens import AliasToken, AnchorToken, TagToken

MAX_BYTES = 128 * 1024
MAX_ENTRIES = 128
MAX_DEPTH = 4
PACKAGE = Path(__file__).absolute().parents[1]
NETWORK_OR_PROCESS = {"socket", "urllib", "requests", "http", "subprocess"}
OVERRIDE = re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:the\s+)?system\s+prompt", re.I)


class UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[str, Any]:
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise ValueError("El YAML requiere claves de texto únicas.")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def guarded_stat(path: Path) -> os.stat_result:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        stat.FILE_ATTRIBUTE_REPARSE_POINT & getattr(info, "st_file_attributes", 0)
    ):
        raise ValueError("Enlace simbólico o punto de reanálisis fuera de alcance.")
    return info


def inspect_files(root: Path, relative_target: Path, *, strict: bool = False) -> dict[str, bytes]:
    if relative_target.anchor or len(relative_target.parts) != 1 or not re.fullmatch(
        r"[a-z0-9]+(?:-[a-z0-9]+)*", relative_target.name
    ):
        raise ValueError("Se requiere el nombre de una carpeta directa dentro de la raíz autorizada.")
    root = root.absolute()
    target = root / relative_target
    for segment in (*reversed(target.parents), target):
        if not stat.S_ISDIR(guarded_stat(segment).st_mode):
            raise ValueError("El objetivo debe ser un directorio autorizado.")

    files: dict[str, bytes] = {}
    if strict:
        with os.scandir(target) as children:
            for child in children:
                if child.name not in {"SKILL.md", "scripts", "references"}:
                    raise ValueError("El paquete contiene una entrada no admitida.")
    pending = [(target / "SKILL.md", {".md"}, 0)]
    for folder, extensions in (("scripts", {".py"}), ("references", {".md", ".txt", ".json"})):
        directory = target / folder
        try:
            info = guarded_stat(directory)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"{folder}/ debe ser un directorio.")
        pending.append((directory, extensions, 0))

    entries = 0
    while pending:
        path, extensions, depth = pending.pop()
        info = guarded_stat(path)
        entries += 1
        if entries > MAX_ENTRIES or depth > MAX_DEPTH:
            raise ValueError("Se superó el límite de entradas o profundidad.")
        if stat.S_ISDIR(info.st_mode) and path != target / "SKILL.md":
            with os.scandir(path) as children:
                for child in children:
                    if len(pending) + entries >= MAX_ENTRIES:
                        raise ValueError("Se superó el límite de entradas.")
                    if child.name.startswith(".") or child.name == "__pycache__":
                        if strict:
                            raise ValueError("El paquete contiene una entrada no admitida.")
                        entries += 1
                        continue
                    pending.append((Path(child.path), extensions, depth + 1))
        elif stat.S_ISREG(info.st_mode) and path.suffix.lower() in extensions:
            if info.st_nlink != 1:
                raise ValueError("Los archivos con enlaces duros quedan fuera de alcance.")
            if info.st_size > MAX_BYTES:
                raise ValueError("Un archivo excede el límite de tamaño.")
            with path.open("rb") as reader:
                opened = os.fstat(reader.fileno())
                if not os.path.samestat(info, opened) or opened.st_nlink != 1:
                    raise ValueError("El archivo cambió durante la inspección.")
                content = reader.read(MAX_BYTES + 1)
                if strict:
                    current = guarded_stat(path)
                    if not os.path.samestat(opened, current) or (
                        current.st_size, current.st_mtime_ns, current.st_ctime_ns, current.st_nlink
                    ) != (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink):
                        raise ValueError("El archivo cambió durante la inspección.")
            if len(content) > MAX_BYTES:
                raise ValueError("Un archivo excede el límite de tamaño.")
            files[path.relative_to(target).as_posix()] = content
        elif strict:
            raise ValueError("El paquete contiene una entrada no admitida.")
    return files


def parse_frontmatter(text: str, dirname: str) -> tuple[dict[str, Any], str]:
    lines = text.splitlines()
    if not lines or lines[0] != "---" or "---" not in lines[1:]:
        raise ValueError("SKILL.md requiere frontmatter YAML delimitado.")
    end = lines.index("---", 1)
    header = "\n".join(lines[1:end])
    if any(isinstance(token, (AliasToken, AnchorToken, TagToken)) for token in yaml.scan(header)):
        raise ValueError("El frontmatter no admite alias, anclas ni etiquetas YAML.")
    fields = yaml.load(header, Loader=UniqueKeyLoader)
    if not isinstance(fields, dict):
        raise ValueError("El frontmatter YAML debe ser un mapa.")
    name, description = fields.get("name"), fields.get("description")
    if not isinstance(name, str) or len(name) > 64 or name != dirname or not re.fullmatch(
        r"[a-z0-9]+(?:-[a-z0-9]+)*", name
    ):
        raise ValueError("El nombre debe coincidir con su carpeta y usar kebab-case de hasta 64 caracteres.")
    if not isinstance(description, str) or not 1 <= len(description.strip()) <= 1024:
        raise ValueError("La descripción requiere entre 1 y 1024 caracteres.")
    if "license" in fields and not isinstance(fields["license"], str):
        raise ValueError("license debe ser texto.")
    metadata = fields.get("metadata", {})
    if not isinstance(metadata, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in metadata.items()
    ):
        raise ValueError("metadata debe contener claves y valores de texto.")
    return fields, "\n".join(lines[end + 1:])


def python_findings(text: str, path: str, body: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if path not in body:
        findings.append({"rule": "script_no_documentado", "file": path})
    try:
        tree = ast.parse(text)
    except SyntaxError as error:
        findings.append({"rule": "sintaxis_python", "file": path, "line": error.lineno})
        return findings
    writes = False
    for node in ast.walk(tree):
        rule = None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in {"eval", "exec", "compile", "__import__"}:
                rule = "llamada_dinamica"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            writes |= node.func.attr in {"write_text", "write_bytes"}
        elif isinstance(node, ast.Attribute) and node.attr in {"environ", "getenv"}:
            rule = "api_de_entorno"
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            modules = [item.name for item in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if any(module.split(".")[0] in NETWORK_OR_PROCESS for module in modules):
                rule = "capacidad_red_o_proceso"
        if rule:
            findings.append({"rule": rule, "file": path, "line": node.lineno})
    if writes and "references" in text:
        findings.append({"rule": "coincidencia_referencias_y_escritura", "file": path})
    return findings


def audit_skill(root: Path, relative_target: Path) -> dict[str, Any]:
    try:
        files = inspect_files(root, relative_target)
        contents = {path: raw.decode("utf-8-sig") for path, raw in files.items()}
        if "SKILL.md" not in contents:
            raise ValueError("Falta un archivo regular SKILL.md.")
        fields, body = parse_frontmatter(contents["SKILL.md"], relative_target.name)
        findings = []
        for path, text in sorted(contents.items()):
            suffix = Path(path).suffix.lower()
            if suffix == ".py":
                findings.extend(python_findings(text, path, body))
            elif suffix in {".md", ".txt"} and OVERRIDE.search(text):
                findings.append({"rule": "indicador_anulacion_instrucciones", "file": path})
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as error:
        # Los mensajes de PyYAML y de I/O pueden incluir contenido o rutas privadas.
        detail = error.args[0] if type(error) is ValueError else type(error).__name__
        return {"subject": relative_target.name, "status": "blocked", "schema_valid": False,
                "findings_count": None, "findings": [], "reason": detail}
    return {
        "subject": fields["name"],
        "status": "review_required" if findings else "no_indicators",
        "schema_valid": True,
        "declared_author": fields.get("metadata", {}).get("author"),
        "declared_license": fields.get("license"),
        "files": {path: hashlib.sha256(raw).hexdigest() for path, raw in sorted(files.items())},
        "findings_count": len(findings),
        "findings": findings,
        "limitations": ["Validación local. AST y reglas heurísticas. Sin ejecución dinámica."],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=Path(PACKAGE.name))
    args = parser.parse_args()
    result = audit_skill(PACKAGE.parent, args.target)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return int(result["status"] == "blocked")


if __name__ == "__main__":
    raise SystemExit(main())
