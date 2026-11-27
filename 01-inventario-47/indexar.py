# -*- coding: utf-8 -*-
"""
Punto 47: Explorar biblioteca de cybersecurity skills (Anthropic-Cybersecurity-Skills)
Extrae el frontmatter YAML de las 818 skills, genera inventario.csv,
un resumen estadistico por subdominio y el grafico estadisticas_dominios.png.
"""
import pathlib
import csv
import yaml
from collections import Counter
import matplotlib.pyplot as plt

BASE_DIR = pathlib.Path(__file__).resolve().parent
REPO_DIR = BASE_DIR.parent / "Anthropic-Cybersecurity-Skills"
SKILLS_DIR = REPO_DIR / "skills"

def parse_frontmatter(skill_md: pathlib.Path) -> dict:
    txt = skill_md.read_text(encoding="utf-8", errors="ignore")
    if not txt.startswith("---"):
        return {}
    parts = txt.split("---", 2)
    if len(parts) < 3:
        return {}
    meta = yaml.safe_load(parts[1])
    return meta if isinstance(meta, dict) else {}

def fmt_list(val) -> str:
    if isinstance(val, list):
        out = []
        for x in val:
            if isinstance(x, dict):
                out.append(str(x.get("id") or x.get("technique") or x))
            else:
                out.append(str(x))
        return "; ".join(out)
    elif isinstance(val, dict):
        return "; ".join(f"{k}:{v}" for k, v in val.items())
    return str(val or "")

def main():
    rows = []
    subdomains = Counter()
    authors = Counter()
    with_scripts = 0
    with_references = 0
    with_assets = 0

    for skill_md in sorted(SKILLS_DIR.glob("*/SKILL.md")):
        meta = parse_frontmatter(skill_md)
        folder = skill_md.parent
        has_scripts = (folder / "scripts").is_dir()
        has_refs = (folder / "references").is_dir()
        has_assets = (folder / "assets").is_dir()
        if has_scripts: with_scripts += 1
        if has_refs: with_references += 1
        if has_assets: with_assets += 1

        sub = str(meta.get("subdomain", "unknown")).strip()
        subdomains[sub] += 1
        authors[str(meta.get("author", "unknown")).strip()] += 1

        lines_count = len(skill_md.read_text(encoding="utf-8", errors="ignore").splitlines())

        rows.append({
            "name": meta.get("name", folder.name),
            "subdomain": sub,
            "domain": meta.get("domain", "cybersecurity"),
            "version": meta.get("version", ""),
            "author": meta.get("author", ""),
            "license": meta.get("license", ""),
            "tags": fmt_list(meta.get("tags", [])),
            "mitre_attack": fmt_list(meta.get("mitre_attack", [])),
            "nist_csf": fmt_list(meta.get("nist_csf", [])),
            "atlas_techniques": fmt_list(meta.get("atlas_techniques", [])),
            "d3fend_techniques": fmt_list(meta.get("d3fend_techniques", [])),
            "nist_ai_rmf": fmt_list(meta.get("nist_ai_rmf", [])),
            "mitre_f3": fmt_list(meta.get("mitre_f3", [])),
            "has_scripts": has_scripts,
            "has_references": has_refs,
            "has_assets": has_assets,
            "lines": lines_count,
            "description": " ".join(str(meta.get("description", "")).split()),
            "path": f"skills/{folder.name}/SKILL.md",
        })

    csv_path = BASE_DIR / "inventario.csv"
    fieldnames = list(rows[0].keys())
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    sub_csv = BASE_DIR / "resumen_subdominios.csv"
    with open(sub_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["subdomain", "count", "percentage"])
        for sub, cnt in subdomains.most_common():
            w.writerow([sub, cnt, f"{(cnt / len(rows)) * 100:.2f}%"])

    # Grafico Top 20 subdominios + todos los 34
    top_subs = subdomains.most_common(34)
    labels = [s[0] for s in top_subs][::-1]
    values = [s[1] for s in top_subs][::-1]

    plt.figure(figsize=(11, 9))
    bars = plt.barh(labels, values, color="#1F3B5C", edgecolor="#0D1F33")
    for bar, v in zip(bars, values):
        plt.text(v + 0.6, bar.get_y() + bar.get_height()/2, str(v),
                 va="center", fontsize=8.5, color="#1F3B5C", fontweight="bold")
    plt.title(f"Anthropic Cybersecurity Skills: Distribucion por Subdominio (Total = {len(rows)} skills)",
              fontsize=12, fontweight="bold", pad=12)
    plt.xlabel("Cantidad de Skills", fontsize=10)
    plt.xlim(0, max(values) * 1.12)
    plt.grid(axis="x", linestyle="--", alpha=0.4)
    plt.tight_layout()
    chart_path = BASE_DIR / "estadisticas_dominios.png"
    plt.savefig(chart_path, dpi=180)
    plt.close()

    print(f"[OK] Total skills indexadas: {len(rows)}")
    print(f"[OK] Total subdominios: {len(subdomains)}")
    print(f"[OK] Con carpeta scripts/: {with_scripts} | references/: {with_references} | assets/: {with_assets}")
    print(f"[OK] Top 10 subdominios: {subdomains.most_common(10)}")
    print(f"[OK] Archivos generados: {csv_path.name}, {sub_csv.name}, {chart_path.name}")

if __name__ == "__main__":
    main()
