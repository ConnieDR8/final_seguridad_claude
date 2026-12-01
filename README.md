# Seguridad de Agentes IA y Protocolo MCP

Proyecto académico de Seguridad Informática — Grupo 4.

## Objetivo

Evaluar la seguridad de agentes de inteligencia artificial,
ecosistemas de Agent Skills y herramientas MCP mediante
experimentación defensiva, auditoría estática y controles
de ejecución en ambientes locales autorizados.

## Estado del proyecto

| Punto | Requisito | Estado |
| --- | --- | --- |
| 47 | Inventario de Cybersecurity Skills | Validado |
| 48 | Mapeo de frameworks de seguridad | Validado |
| 49 | Configuración de Claude Desktop | Validado |
| 50 | Reconocimiento automatizado | Validado con alcance sintético |
| 51 | Proteus oficial | Punto literal sin acreditar. Laboratorio estático independiente ejecutado, ampliación dinámica preparada y plan oficial sin ejecutar. |
| 52 | Cisco MCP Scanner | Análisis estático YARA validado manualmente. |
| 53 | Skill personalizada | Auditoría local validada y skill utilizada en Claude según la validación manual del equipo. |

El equipo avanzó con el laboratorio independiente. Ante la ausencia de
una licencia explícita identificada para el código de Proteus consultado,
el código oficial queda fuera de la ejecución y de la distribución.

## Estructura del repositorio

| Directorio | Propósito |
| --- | --- |
| 01-inventario-47/ | Inventario de skills comunitarias |
| 02-mapeo-frameworks-48/ | Mapeo de frameworks |
| 03-lab-claude-recon-49-50/ | Claude Desktop y laboratorio MCP |
| 04-proteus-51/ | Plan oficial sin ejecutar y laboratorio defensivo independiente |
| 05-pipeline-scanner-52/ | Scanner MCP y pipeline defensivo |
| 06-skill-propia-53/ | Skill personalizada del Grupo 4 |
| docs/ | Documentación técnica y trazabilidad |

### Infraestructura del laboratorio

El laboratorio HTTP se ejecuta directamente mediante Python y no requiere Docker, Docker Compose ni una instalación de DVWA. Durante la planificación inicial se contempló un contenedor DVWA, pero esta alternativa fue descartada en favor de un servidor HTTP sintético con alcance restringido.

Las referencias a DVWA presentes en las evidencias corresponden exclusivamente al contenido simulado del portal. Docker se menciona en la documentación de Proteus como parte de la infraestructura experimental del framework oficial, cuya campaña no fue ejecutada en este proyecto.

## Arquitectura y dependencias

1. El inventario y el mapeo generan CSV, gráficos y datos de cobertura.
2. Claude Desktop Free usa el servidor MCP por STDIO. Su herramienta inspecciona
   un portal HTTP sintético propio en loopback tras verificar la admisión vigente.
3. El modo `--admit` del pipeline 05 evalúa una asociación fija entre la skill
   `inspecting-synthetic-http-lab` y la herramienta `inspect_synthetic_lab`.
   Ejecuta Cisco YARA, el auditor y Ollama en secuencia, publica el veredicto
   determinista y genera evidencia de la comprobación MCP.
   [Admisión operativa, gráficos y sesión experimental](docs/admision-mcp.md)
4. El componente 04 usa el auditor del punto 53 para evaluar ocho casos
   sintéticos fijos. Exporta sus observaciones por el contrato externo v1.
   El plan oficial se importa por separado como datos con resultados
   indisponibles. [Metodología y diferencias](docs/laboratorio-defensivo-independiente.md)
5. La ampliación dinámica clasifica diez casos fijos en cinco rondas con
   Ollama local. Verifica cada decisión y motivo con etiquetas previas
   y exporta una fuente independiente por el contrato externo v1.
   La corrida real queda pendiente. [Diseño y ejecución manual](docs/evaluacion-dinamica-ollama.md)

El entorno de los componentes 01, 02, 03, 05 y 06 usa Python 3.12.6.
`requirements.txt` declara PyYAML para metadatos, Matplotlib para los
gráficos de inventario y mapeo, y MCP SDK 2.3.0 para el servidor y las pruebas
STDIO. Cisco MCP Scanner 4.8.7 es una herramienta instalada por separado
que ejecuta YARA. El arnés del punto 51 usa Python 3.13, su biblioteca
estándar y Git local para una eventual ejecución autorizada.

Ollama 0.40.19 con Qwen3 4B fue verificado manualmente como recurso.
La evaluación dinámica usa su endpoint loopback y la biblioteca estándar
de Python. Gemini API queda fuera de la evaluación. Ninguno está integrado
con Proteus oficial.

## Resultados verificados

- 818 skills comunitarias inventariadas.
- Seis frameworks considerados en el mapeo.
- Siete observaciones HTTP en el laboratorio sintético.
- Cisco MCP Scanner 4.8.7: YARA devolvió SAFE y cero hallazgos en 5,516 s
  durante una ejecución manual sobre `inspect_synthetic_lab`. La última
  corrida real registró el mismo resultado en **6,25 s**.
- Skill personalizada: cargada y utilizada en Claude.
- Auditor local: frontmatter válido, tres archivos revisados y cero indicadores.
- Laboratorio independiente: 7 de 8 casos concordaron con sus etiquetas
  (87,5 %), 4 bloqueos observados y 0 no evaluados. El auditor no señaló la
  referencia Markdown rota.
- La línea base tiene 57 pruebas. La validación automatizada de decisiones
  usa fixtures. La corrida operativa con Cisco y Ollama terminó en
  `REVIEW` y el servidor denegó la llamada por STDIO. El usuario también
  comprobó la denegación desde Claude Desktop.
  [Resultados de admisión](docs/admision-mcp.md#resultado-observado)

SAFE solo indica el resultado de las reglas YARA aplicadas. El entorno reducido
del subproceso limita las variables heredadas y carece de aislamiento de sandbox.
El auditor usa reglas heurísticas. El código de salida cero indica que la
operación terminó según su contrato y puede coexistir con indicadores.

## Reproducción local

Desde la raíz del repositorio en PowerShell, con el entorno ya preparado:

```powershell
& ./.venv/Scripts/python.exe -B ./05-pipeline-scanner-52/pipeline.py --full-evaluation --scanner-timeout 60
```

La admisión usa Cisco MCP Scanner 4.8.7 instalado con `uv` y Ollama local
con `qwen3:4b` disponible. El comando publica un registro con el resultado.
[Requisitos, códigos de salida y demostración](docs/admision-mcp.md)

Para ejecutar las suites:

```powershell
foreach ($component in '03-lab-claude-recon-49-50','04-proteus-51','05-pipeline-scanner-52','06-skill-propia-53') {
    Push-Location $component
    try {
        & ../.venv/Scripts/python.exe -B -m unittest discover -s tests -v
        if ($LASTEXITCODE -ne 0) { throw "Falló la validación de $component" }
    } finally {
        Pop-Location
    }
}
```

Usa `--admit --scanner-timeout 60` para evaluar solo el candidato. El modo completo deja `experimental_summary.png` y `dashboard.png`, con sus SVG, en `05-pipeline-scanner-52/experimental-evidence/<session_id>/`. El modo `--visualize-session <session_id>` los regenera desde las fuentes verificadas.
[Guía del pipeline y revisión humana](docs/admision-mcp.md)

La CLI del consolidador anterior quedó archivada en `v0.3.0-defensive-pipeline`. Las evidencias históricas siguen disponibles.
El [laboratorio MCP](03-lab-claude-recon-49-50/README_MCP.md) documenta
la reproducción del punto 50 y la guía del punto 51 documenta el modo de
planificación independiente. [Guía de Proteus](docs/validacion-proteus-oficial.md)

## Evidencias

- [Inventario de 818 skills](01-inventario-47/inventario.csv) y [mapeo de seis frameworks](02-mapeo-frameworks-48/resumen_frameworks.csv).
- [Validación de Claude y MCP](03-lab-claude-recon-49-50/evidence/08_mcp_validation.json).
- [Plan de Proteus](04-proteus-51/evidence/01_plan_validacion_defensiva.json) y [antecedente agregado del integrante](docs/antecedente-experimental-proteus.md).
- [Última corrida real de Cisco](05-pipeline-scanner-52/evidence/run-20261129T210705580290Z/report.json) e [informe integrado](05-pipeline-scanner-52/evidence/run-20261129T215028839900Z/report.json).
- [Evidencia del laboratorio independiente](04-proteus-51/evidence/defensive-20261129T215028234880Z/report.json), con [CSV](04-proteus-51/evidence/defensive-20261129T215028234880Z/metrics.csv) y [gráfico SVG](04-proteus-51/evidence/defensive-20261129T215028234880Z/metrics.svg).
- [Licencia y avisos de las skills incorporadas](docs/licencias-skills-incorporadas.md).

## Documentación técnica

- [Laboratorio MCP](03-lab-claude-recon-49-50/README_MCP.md)
- [Pipeline de admisión MCP](docs/admision-mcp.md)
- [Validación de Proteus](docs/validacion-proteus-oficial.md)
- [Integración de los puntos 52 y 53](docs/integracion-52-53.md)

## Referencias principales

- [Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)
- [Proteus: artículo científico](https://arxiv.org/abs/2605.11891v2)
- [Proteus: repositorio oficial](https://github.com/SJTU-iBDS-Lab/proteus)
- [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner)
- [Model Context Protocol](https://modelcontextprotocol.io/)
- [Agent Skills](https://agentskills.io/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [MITRE D3FEND](https://d3fend.mitre.org/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

## Ética, autorización y propiedad intelectual

### Restricciones éticas del proyecto

De acuerdo con las condiciones establecidas por el docente,
el incumplimiento de las normas éticas implica la anulación
del proyecto.

El Grupo 4 establece las siguientes restricciones:

1. Utilizar exclusivamente ambientes autorizados (laboratorios
   propios o CTF).
2. No realizar evaluaciones sobre sistemas de producción sin
   autorización escrita.
3. No compartir exploits ni vulnerabilidades zero-day.

Adicionalmente, el equipo establece los siguientes controles:

- Utilizar datos sintéticos en los experimentos.
- Aplicar el principio de mínimo privilegio.
- No ejecutar automáticamente código no confiable.
- No exponer credenciales ni información sensible.
- Mantener trazabilidad de los experimentos realizados.
- Diferenciar resultados observados, históricos, simulados
  y esperados.

### Propiedad intelectual y uso de Proteus

Referencia científica:

- Artículo: Proteus: A Self-Evolving Red Team for Agent
  Skill Ecosystems.
- arXiv: https://arxiv.org/abs/2605.11891v2
- Repositorio: https://github.com/SJTU-iBDS-Lab/proteus
- Commit consultado:
  033a1a9beaa004fa6b78a643f3b59034aea24923

No se identificó una licencia explícita del código fuente
en el commit consultado.

La licencia del artículo científico no implica automáticamente
una autorización equivalente sobre el código fuente.

Por precaución, el repositorio oficial se mantiene separado
del repositorio académico del Grupo 4.

El equipo no incorpora ni redistribuye código fuente oficial
sin contar con las condiciones de uso correspondientes.

La atribución a los investigadores no sustituye una licencia
ni una autorización de utilización.

### Integridad experimental

El arnés defensivo desarrollado por el Grupo 4 contiene casos
sintéticos para evaluar componentes de puntuación, veto
y generación de informes.

Los resultados esperados no constituyen evidencia de una
ejecución oficial de Proteus.

La validación de componentes individuales tampoco equivale
a reproducir la campaña red team auto-evolutiva completa.

La ejecución oficial permanece condicionada a la verificación
de los permisos de uso y del aislamiento efectivo del entorno.

El equipo prioriza el cumplimiento ético, la propiedad
intelectual, la seguridad y la integridad académica.
