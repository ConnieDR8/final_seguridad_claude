# Punto 48 — Mapeo de Skills a Frameworks (MITRE ATT&CK, NIST CSF 2.0, MITRE ATLAS, D3FEND)

## 1. Cobertura Global por Framework (sobre 818 Skills)

| Framework | Versión | Skills Mapeadas | % del Total | Elementos Únicos Cubiertos |
| :--- | :--- | :--- | :--- | :--- |
| **MITRE ATT&CK** | v19.1 | **806** | **98.5%** | 292 técnicas y subtécnicas |
| **NIST CSF** | 2.0 | **805** | **98.4%** | 6 funciones / 22 categorías |
| **MITRE D3FEND** | v1.4.0 | **139** | **17.0%** | 64 contramedidas defensivas |
| **NIST AI RMF** | 1.0 | **97** | **11.9%** | 4 funciones (GOVERN, MAP, MEASURE, MANAGE) |
| **MITRE F3 (Fight Fraud)** | v1.1 | **94** | **11.5%** | 68 técnicas de fraude financiero |
| **MITRE ATLAS** | 2026.07 | **93** | **11.4%** | 22 técnicas adversariales contra IA/ML |

---

## 2. Análisis por Framework

### 2.1 MITRE ATT&CK v19.1 (292 técnicas únicas)
Las 10 técnicas con mayor concentración de skills en la biblioteca son:
1. **`T1190` (Exploit Public-Facing Application):** 235 skills
2. **`T1078` (Valid Accounts):** 223 skills
3. **`T1059` (Command and Scripting Interpreter):** 170 skills
4. **`T1046` (Network Service Discovery):** 96 skills
5. **`T1083` (File and Directory Discovery):** 93 skills
6. **`T1078.004` (Cloud Accounts):** 92 skills
7. **`T1059.007` (JavaScript):** 73 skills
8. **`T1055` (Process Injection):** 72 skills
9. **`T1530` (Data from Cloud Storage):** 71 skills
10. **`T1071` (Application Layer Protocol):** 60 skills

> **Visualización en MITRE ATT&CK Navigator:**
> El archivo `attack_navigator_layer.json` generado en esta carpeta contiene las 292 técnicas ponderadas por cantidad de skills. Para visualizarlo en vivo durante la demo:
> 1. Abrir [https://mitre-attack.github.io/attack-navigator/](https://mitre-attack.github.io/attack-navigator/)
> 2. Clic en **Open Existing Layer** -> **Upload from local**
> 3. Seleccionar `02-mapeo-frameworks-48/attack_navigator_layer.json`.

### 2.2 NIST Cybersecurity Framework (CSF) 2.0
Distribución de referencias por las 6 funciones principales:
- **Detect (`DE`):** 938 referencias (la función más fuerte: monitoreo continuo `DE.CM` y análisis de eventos `DE.AE`).
- **Protect (`PR`):** 821 referencias (seguridad de plataforma `PR.PS`, datos `PR.DS` e identidad `PR.AA`).
- **Identify (`ID`):** 676 referencias (evaluación de riesgos `ID.RA` e inventario de activos `ID.AM`).
- **Respond (`RS`):** 286 referencias (análisis forense `RS.AN` y mitigación `RS.MI`).
- **Govern (`GV`):** 251 referencias (gestión de riesgos y cadena de suministro `GV.SC`).
- **Recover (`RC`):** **39 referencias** (la función con menor cobertura).

### 2.3 MITRE ATLAS (Seguridad Adversarial en IA/ML)
93 skills cubren 22 técnicas de MITRE ATLAS, destacando:
- `AML.T0066`, `AML.T0070`, `AML.T0082` (45 skills cada una)
- `AML.T0052` (Phishing / Ingeniería social asistida por LLM - 13 skills)
- `AML.T0056` (Extracción de system prompt / metadatos de LLM - 12 skills)
- `AML.T0051` (LLM Prompt Injection directo e indirecto - 11 skills)
- `AML.T0054` (LLM Jailbreak - 11 skills)

### 2.4 MITRE D3FEND v1.4.0 (Contramedidas Defensivas)
139 skills incluyen mapeo explícito a 64 técnicas D3FEND, lideradas por:
- *File Metadata Consistency Validation* (69 skills)
- *Application Protocol Command Analysis* (65 skills)
- *Content Format Conversion* (62 skills)
- *Execution Isolation* (46 skills)
- *File Content Analysis* (40 skills)

---

## 3. Identificación de Brechas de Cobertura (Gap Analysis)

El cruce de matrices revela **4 vacíos críticos** que justifican tanto el pipeline con **Proteus (Puntos 51-52)** como nuestra **Skill Personalizada (Punto 53)**:

1. **Brecha en Cadena de Suministro de Skills y Servidores MCP (MITRE ATLAS + NIST `GV.SC`):**
   - Aunque existen skills generales de `ai-security` (prompt injection, RAG vector stores), **no existe una skill dedicada a auditar paquetes `SKILL.md` de terceros frente a fugas adaptativas (mutaciones estilo Proteus, ocultamiento semántico en frontmatter/scripts y abuso de herramientas MCP)**.
   - **Acción (Punto 53):** Diseñar la skill original `auditing-agent-skills-for-adaptive-leakage` mapeada a **ATT&CK (`T1195.002`, `T1059`)**, **NIST CSF (`GV.SC-07`, `DE.CM-09`)**, **MITRE ATLAS (`AML.T0051`, `AML.T0010`)** y **MITRE D3FEND (`Execution Isolation`, `File Content Analysis`)**.
2. **Brecha en NIST CSF `Recover (RC)`:** Solo 39 referencias frente a 938 en `Detect (DE)` (3.9% del volumen de `Detect`).
3. **Brecha en MITRE ATT&CK `Resource Development (TA0042)` e `Impact (TA0040)`:** Solo 22 y 50 skills respectivamente, comparado con 467 en `Initial Access`.
4. **Brecha en MITRE D3FEND:** Solo el 17.0% de las skills (139/818) documenta contramedidas D3FEND explícitas.
