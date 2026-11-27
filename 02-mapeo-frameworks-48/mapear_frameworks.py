# -*- coding: utf-8 -*-
"""
Punto 48: Mapear skills a frameworks (MITRE ATT&CK, NIST CSF 2.0, MITRE ATLAS, MITRE D3FEND, NIST AI RMF, MITRE F3)
Genera:
  - matriz_cobertura.csv: mapeo skill x framework
  - resumen_frameworks.csv: cobertura total por framework
  - attack_navigator_layer.json: capa para MITRE ATT&CK Navigator v4.5
  - heatmap_navigator.png: visualizacion tipo heatmap de las top tecnicas ATT&CK y cobertura por tactica
  - cobertura_nist_atlas.png: graficos de NIST CSF 2.0, MITRE ATLAS y MITRE D3FEND
"""
import pathlib
import csv
import json
import re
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

def extract_ids(val, pattern=None):
    items = []
    if isinstance(val, list):
        for x in val:
            if isinstance(x, dict):
                for v in x.values():
                    items.append(str(v))
            else:
                items.append(str(x))
    elif isinstance(val, dict):
        for v in val.values():
            if isinstance(v, list):
                items.extend(str(i) for i in v)
            else:
                items.append(str(v))
    elif val:
        items.append(str(val))
    joined = " ".join(items)
    if pattern:
        return sorted(set(re.findall(pattern, joined)))
    return [i.strip() for i in items if i.strip()]

def main():
    attack_counter = Counter()
    nist_fn_counter = Counter()
    nist_cat_counter = Counter()
    atlas_counter = Counter()
    d3fend_counter = Counter()
    airmf_counter = Counter()
    f3_counter = Counter()

    fw_totals = Counter()
    matrix_rows = []

    for skill_md in sorted(SKILLS_DIR.glob("*/SKILL.md")):
        meta = parse_frontmatter(skill_md)
        name = meta.get("name", skill_md.parent.name)
        sub = str(meta.get("subdomain", "unknown"))

        att = extract_ids(meta.get("mitre_attack"), r"\bT\d{4}(?:\.\d{3})?\b")
        nist = extract_ids(meta.get("nist_csf"), r"\b(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}(?:-\d{2})?\b")
        atlas = extract_ids(meta.get("atlas_techniques"), r"\bAML\.T\d{4}(?:\.\d{3})?\b")
        d3f = extract_ids(meta.get("d3fend_techniques"), None)
        airmf = extract_ids(meta.get("nist_ai_rmf"), r"\b(?:GOVERN|MAP|MEASURE|MANAGE)-\d+\.\d+\b")
        f3 = extract_ids(meta.get("mitre_f3"), r"\b(?:F|T)\d{4}(?:\.\d{3})?\b")

        if att: fw_totals["MITRE ATT&CK v19.1"] += 1
        if nist: fw_totals["NIST CSF 2.0"] += 1
        if d3f: fw_totals["MITRE D3FEND v1.4"] += 1
        if airmf: fw_totals["NIST AI RMF 1.0"] += 1
        if f3: fw_totals["MITRE F3 v1.1"] += 1
        if atlas: fw_totals["MITRE ATLAS"] += 1

        for t in att: attack_counter[t] += 1
        for n in nist:
            fn = n.split(".")[0]
            cat = n.split("-")[0]
            nist_fn_counter[fn] += 1
            nist_cat_counter[cat] += 1
        for a in atlas: atlas_counter[a] += 1
        for d in d3f: d3fend_counter[d] += 1
        for r in airmf: airmf_counter[r.split("-")[0]] += 1
        for f_id in f3: f3_counter[f_id] += 1

        matrix_rows.append({
            "skill_name": name,
            "subdomain": sub,
            "mitre_attack_count": len(att),
            "mitre_attack_ids": "; ".join(att),
            "nist_csf_count": len(nist),
            "nist_csf_ids": "; ".join(nist),
            "mitre_atlas_ids": "; ".join(atlas),
            "mitre_d3fend_ids": "; ".join(d3f),
            "nist_ai_rmf_ids": "; ".join(airmf),
            "mitre_f3_ids": "; ".join(f3),
            "total_frameworks_mapped": sum(bool(x) for x in [att, nist, atlas, d3f, airmf, f3])
        })

    # 1. Guardar matriz_cobertura.csv
    with open(BASE_DIR / "matriz_cobertura.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(matrix_rows[0].keys()))
        w.writeheader()
        w.writerows(matrix_rows)

    # 2. Guardar resumen_frameworks.csv
    total_skills = len(matrix_rows)
    with open(BASE_DIR / "resumen_frameworks.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["framework", "skills_mapped", "total_skills", "coverage_pct", "unique_ids_count"])
        unique_map = {
            "MITRE ATT&CK v19.1": len(attack_counter),
            "NIST CSF 2.0": len(nist_cat_counter),
            "MITRE D3FEND v1.4": len(d3fend_counter),
            "NIST AI RMF 1.0": len(airmf_counter),
            "MITRE F3 v1.1": len(f3_counter),
            "MITRE ATLAS": len(atlas_counter),
        }
        for fw, cnt in fw_totals.most_common():
            w.writerow([fw, cnt, total_skills, f"{(cnt/total_skills)*100:.1f}%", unique_map.get(fw, 0)])

    # 3. Generar attack_navigator_layer.json
    max_score = max(attack_counter.values(), default=1)
    layer = {
        "name": "Anthropic Cybersecurity Skills - Cobertura MITRE ATT&CK (818 skills)",
        "versions": {"attack": "19", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Mapa de calor generado automaticamente en el Punto 48 del Proyecto Final (URP)",
        "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": [
            {"techniqueID": tech, "score": count, "comment": f"Cubierta por {count} skills", "enabled": True}
            for tech, count in sorted(attack_counter.items())
        ],
        "gradient": {
            "colors": ["#fff5f0", "#fb6a4a", "#a50f15"],
            "minValue": 1,
            "maxValue": max_score
        },
        "legendItems": [
            {"label": "1-10 skills", "color": "#fff5f0"},
            {"label": "11-50 skills", "color": "#fb6a4a"},
            {"label": "50+ skills", "color": "#a50f15"}
        ]
    }
    (BASE_DIR / "attack_navigator_layer.json").write_text(json.dumps(layer, indent=2), encoding="utf-8")

    # 4. Grafico 1: heatmap_navigator.png (Cobertura por los 6 frameworks + Top 20 tecnicas ATT&CK)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 6))
    fws = [k for k, _ in fw_totals.most_common()][::-1]
    fvals = [v for _, v in fw_totals.most_common()][::-1]
    bars1 = ax1.barh(fws, fvals, color="#C0392B")
    for b, v in zip(bars1, fvals):
        ax1.text(v + 8, b.get_y() + b.get_height()/2, f"{v} ({v/total_skills*100:.1f}%)",
                 va="center", fontsize=8.5, fontweight="bold")
    ax1.set_xlim(0, 930)
    ax1.set_title("Skills Mapeadas por Framework (de 818)", fontsize=11, fontweight="bold")
    ax1.set_xlabel("Cantidad de Skills")
    ax1.grid(axis="x", linestyle="--", alpha=0.4)

    top_att = attack_counter.most_common(20)[::-1]
    t_labels = [t[0] for t in top_att]
    t_vals = [t[1] for t in top_att]
    bars2 = ax2.barh(t_labels, t_vals, color="#1F3B5C")
    for b, v in zip(bars2, t_vals):
        ax2.text(v + 2, b.get_y() + b.get_height()/2, str(v), va="center", fontsize=8)
    ax2.set_xlim(0, max(t_vals) * 1.15)
    ax2.set_title(f"Top 20 Tecnicas MITRE ATT&CK ({len(attack_counter)} tecnicas unicas)", fontsize=11, fontweight="bold")
    ax2.set_xlabel("Skills que cubren la tecnica")
    ax2.grid(axis="x", linestyle="--", alpha=0.4)

    plt.tight_layout()
    plt.savefig(BASE_DIR / "heatmap_navigator.png", dpi=180)
    plt.close()

    # 5. Grafico 2: cobertura_nist_atlas.png (NIST CSF 2.0 por Funcion + Top ATLAS + Top D3FEND)
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(15, 5.5))
    fn_names = {"GV": "Govern (GV)", "ID": "Identify (ID)", "PR": "Protect (PR)",
                "DE": "Detect (DE)", "RS": "Respond (RS)", "RC": "Recover (RC)"}
    fn_order = ["GV", "ID", "PR", "DE", "RS", "RC"]
    fn_labels = [fn_names[k] for k in fn_order]
    fn_vals = [nist_fn_counter[k] for k in fn_order]
    b1 = ax1.bar(fn_labels, fn_vals, color="#2E86C1")
    ax1.set_title("NIST CSF 2.0 (Referencias por Funcion)", fontsize=10.5, fontweight="bold")
    ax1.tick_params(axis="x", rotation=30)
    for b, v in zip(b1, fn_vals):
        ax1.text(b.get_x() + b.get_width()/2, v + 10, str(v), ha="center", fontsize=8.5, fontweight="bold")
    ax1.set_ylim(0, max(fn_vals) * 1.15)

    top_atlas = atlas_counter.most_common(12)[::-1]
    a_labels = [a[0] for a in top_atlas]
    a_vals = [a[1] for a in top_atlas]
    b2 = ax2.barh(a_labels, a_vals, color="#8E44AD")
    for b, v in zip(b2, a_vals):
        ax2.text(v + 0.5, b.get_y() + b.get_height()/2, str(v), va="center", fontsize=8)
    ax2.set_xlim(0, max(a_vals, default=1) * 1.18)
    ax2.set_title(f"Top 12 Tecnicas MITRE ATLAS ({len(atlas_counter)} unicas)", fontsize=10.5, fontweight="bold")

    top_d3 = d3fend_counter.most_common(12)[::-1]
    d_labels = [d[0] for d in top_d3]
    d_vals = [d[1] for d in top_d3]
    b3 = ax3.barh(d_labels, d_vals, color="#27AE60")
    for b, v in zip(b3, d_vals):
        ax3.text(v + 0.5, b.get_y() + b.get_height()/2, str(v), va="center", fontsize=8)
    ax3.set_xlim(0, max(d_vals, default=1) * 1.18)
    ax3.set_title(f"Top 12 Contramedidas MITRE D3FEND ({len(d3fend_counter)} unicas)", fontsize=10.5, fontweight="bold")

    plt.tight_layout()
    plt.savefig(BASE_DIR / "cobertura_nist_atlas.png", dpi=180)
    plt.close()

    print("[OK] Cobertura por Framework:")
    for fw, cnt in fw_totals.most_common():
        print(f"   - {fw}: {cnt}/{total_skills} skills ({cnt/total_skills*100:.1f}%)")
    print(f"[OK] Tecnicas unicas: ATT&CK={len(attack_counter)}, ATLAS={len(atlas_counter)}, D3FEND={len(d3fend_counter)}, F3={len(f3_counter)}")
    print(f"[OK] NIST CSF funciones: {dict(nist_fn_counter)}")
    print(f"[OK] Top 10 ATT&CK: {attack_counter.most_common(10)}")
    print(f"[OK] Top 10 ATLAS: {atlas_counter.most_common(10)}")
    print(f"[OK] Top 10 D3FEND: {d3fend_counter.most_common(10)}")

if __name__ == "__main__":
    main()
