# -*- coding: utf-8 -*-
"""
Punto 49: Verificacion local de Cybersecurity Skills.
Lista las skills disponibles en .claude/skills, lee sus metadatos
y comprueba la existencia del archivo CLAUDE.md.
No verifica su activacion efectiva en Claude Desktop.
"""
import pathlib
import yaml

BASE_DIR = pathlib.Path(__file__).resolve().parent
SKILLS_PATH = BASE_DIR / ".claude" / "skills"
CLAUDE_MD = BASE_DIR / "CLAUDE.md"

def main():
    print("=" * 72)
    print(" VERIFICACION DE CONFIGURACION DEL AGENTE CON SKILLS DE SEGURIDAD (P.49)")
    print("=" * 72)
    print(f"[+] Archivo de Guardrails: {CLAUDE_MD.name} ({'OK' if CLAUDE_MD.exists() else 'FALTA'})")
    print(f"[+] Directorio de Skills : {SKILLS_PATH}\n")

    skills = sorted(SKILLS_PATH.glob("*/SKILL.md"))
    print(f"{'#':<3} {'Skill Name':<45} {'Subdomain':<24} {'ATT&CK Mappings'}")
    print("-" * 95)
    for i, smd in enumerate(skills, 1):
        txt = smd.read_text(encoding="utf-8", errors="ignore")
        meta = yaml.safe_load(txt.split("---", 2)[1]) if txt.startswith("---") else {}
        att = ", ".join(str(x) for x in meta.get("mitre_attack", []))
        print(f"{i:<3} {meta.get('name', smd.parent.name):<45} {meta.get('subdomain', ''):<24} {att}")
    print("-" * 95)
    print(f"[OK] Total skills encontradas localmente: {len(skills)}")
    print("[INFO] Activacion en Claude Desktop pendiente de validacion.")

if __name__ == "__main__":
    main()