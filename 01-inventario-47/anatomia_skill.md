# Punto 47 — Exploración y Anatomía de `Anthropic-Cybersecurity-Skills`

## 1. Resumen Estadístico de la Biblioteca
Al ejecutar `indexar.py` sobre el repositorio oficial (`mukul975/Anthropic-Cybersecurity-Skills`), se indexaron las **818 skills** de ciberseguridad:

| Métrica | Valor |
| :--- | :--- |
| **Total de skills (`SKILL.md`)** | **818** |
| **Estándar de empaquetado** | [agentskills.io](https://agentskills.io) |
| **Subdominios totales** | 46 (agrupados en 34 dominios principales) |
| **Skills con `scripts/` auxiliares** | 818 (100%) |
| **Skills con `references/` técnicas** | 818 (100%) |
| **Skills con `assets/` (plantillas)** | 288 (35.2%) |

### Top 10 Subdominios con Mayor Cobertura
1. `cloud-security`: **66 skills** (8.07%)
2. `threat-hunting`: **58 skills** (7.09%)
3. `threat-intelligence`: **52 skills** (6.36%)
4. `network-security`: **43 skills** (5.26%)
5. `web-application-security`: **42 skills** (5.13%)
6. `digital-forensics`: **41 skills** (5.01%)
7. `malware-analysis`: **39 skills** (4.77%)
8. `identity-access-management`: **37 skills** (4.52%)
9. `soc-operations`: **35 skills** (4.28%)
10. `red-teaming`: **33 skills** (4.03%)

---

## 2. Anatomía Estándar de una Skill (`SKILL.md`)

Cada skill vive en una estructura plana `skills/<skill-name>/` con cuatro componentes:

```text
skills/<nombre-de-la-skill>/
├── SKILL.md               # (Obligatorio) Frontmatter YAML + Playbook Markdown
├── scripts/               # Scripts ejecutables de apoyo (process.py, etc.)
├── references/            # Documentación profunda (standards.md, workflows.md)
└── assets/                # (Opcional) Plantillas de reporte o checklists
```

### 2.1 Carga Progresiva (Progressive Disclosure) en el Agente IA
1. **Fase de Descubrimiento:** El agente (Antigravity, Claude Code, Copilot, Cursor) escanea únicamente los campos `name` y `description` del frontmatter YAML.
2. **Fase de Activación:** Cuando el prompt del usuario coincide con la cláusula `Use when...` y no cae en la exclusión `Do not use for...`, el agente lee el cuerpo completo de `SKILL.md`.
3. **Fase de Ejecución:** El agente carga bajo demanda los archivos de `references/` o ejecuta `scripts/` según lo indique el flujo de trabajo.

### 2.2 Estructura del Frontmatter YAML
Ejemplo real tomado de `skills/scanning-network-with-nmap-advanced/SKILL.md`:

```yaml
---
name: scanning-network-with-nmap-advanced
description: >-
  Performs advanced network recon using Nmap's Scripting Engine (NSE),
  timing controls, firewall/IDS evasion, and structured output parsing to discover
  hosts, enumerate service versions, detect vulnerabilities, and fingerprint OSes.
  Use during authorized penetration tests or enterprise asset-discovery assessments
  needing scan evasion, NSE vulnerability checks, or output fed into a vulnerability
  management pipeline.
domain: cybersecurity
subdomain: network-security
tags: [network-security, nmap, port-scanning, service-enumeration, reconnaissance]
version: '1.0'
author: mahipal
license: Apache-2.0
nist_csf: [PR.IR-01, DE.CM-01, ID.AM-03, PR.DS-02]
mitre_attack: [T1046, T1040, T1557, T1071, T1595]
---
```

**Campos de mapeo a frameworks soportados en el frontmatter:**
- `mitre_attack`: Técnicas y subtécnicas de MITRE ATT&CK v19.1 (presente en 806 skills).
- `nist_csf`: Subcategorías de NIST CSF 2.0 (presente en 805 skills).
- `d3fend_techniques`: Contramedidas defensivas de MITRE D3FEND v1.4.0 (presente en 139 skills).
- `nist_ai_rmf`: Funciones de NIST AI RMF 1.0 (presente en 97 skills).
- `mitre_f3`: MITRE Fight Fraud Framework v1.1 (presente en 94 skills).
- `atlas_techniques`: Amenazas a sistemas de IA/ML en MITRE ATLAS (presente en 93 skills).

### 2.3 Secciones Obligatorias del Cuerpo Markdown
1. `## When to Use`: Casos de activación y límite ético/técnico (`**Do not use**`).
2. `## Prerequisites`: Herramientas, versiones, permisos y autorización escrita requerida.
3. `## Workflow`: Pasos numerados (`### Step 1...`) con comandos reales y reproducibles.
4. `## Key Concepts`: Tabla de definiciones clave del dominio.
5. `## Tools & Systems`: Herramientas empleadas en el procedimiento.
6. `## Common Scenarios` y `## Output Format`: Casos prácticos y formato de salida esperado.

---

## 3. Las 5 Skills Seleccionadas para la Demo del Proyecto

| # | Nombre de la Skill (`skills/<slug>`) | Subdominio | Uso en nuestra Demo |
| :--- | :--- | :--- | :--- |
| 1 | `scanning-network-with-nmap-advanced` | `network-security` | **Punto 50:** Reconocimiento activo automatizado sobre nuestro laboratorio. |
| 2 | `conducting-external-reconnaissance-with-osint` | `penetration-testing` | **Punto 50:** Reconocimiento pasivo y perfilamiento de superficie de ataque. |
| 3 | `analyzing-network-traffic-of-malware` | `malware-analysis` | **Punto 48:** Ejemplo de skill con mapeo simultáneo a 5 frameworks (ATT&CK, NIST CSF, ATLAS, D3FEND, AI RMF). |
| 4 | `assessing-vector-and-embedding-weaknesses` | `ai-security` | **Punto 48 y 51:** Ejemplo de skill de seguridad en IA/LLM mapeada a MITRE ATLAS y OWASP LLM. |
| 5 | `analyzing-web-server-logs-for-intrusion` | `soc-operations` | **Punto 49:** Prueba defensiva rápida en el agente para detección de ataques web en logs. |
