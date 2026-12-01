# Integración defensiva de los puntos 52 y 53

| Tarea | Estado |
| --- | --- |
| 004-A · Cisco MCP Scanner | La corrida manual posterior en PowerShell completó YARA con SAFE, cero hallazgos y 5,516 s. |
| 004-B · Skill personalizada | Frontmatter válido, tres archivos revisados y cero indicadores de las reglas aplicadas. El equipo confirmó el uso manual en Claude. |
| 004-C · Pipeline | JSON, CSV y SVG con procedencia por analizador e importación opcional del plan de Proteus. La ejecución oficial sigue pendiente. |

## Punto 52 · Scanner y línea base

[tools.json](../05-pipeline-scanner-52/tools.json) reproduce el nombre, la descripción
y el esquema de entrada registrados por el SDK MCP. La herramienta acepta un
objeto vacío y rechaza propiedades adicionales. Se verificó su definición sin
invocar la herramienta ni iniciar el laboratorio.

[scanner_wrapper.py](../05-pipeline-scanner-52/scanner_wrapper.py) usa
`mcp-scanner --analyzers yara --format raw static --tools`. La versión 4.8.7
procede de la verificación previa del equipo con `uv tool list`. El adaptador
pasa un entorno reducido sin credenciales ni configuración de proxies, usa el
mapa de costes local de LiteLLM y desactiva su telemetría. Una consulta inicial
de ayuda con la configuración predeterminada intentó resolver una URL de ese
mapa y falló en DNS. Se detuvo esa consulta. La corrida registrada usó el
entorno reducido.

En la corrida original del 29 de noviembre de 2026 a las 14:31:40 (Lima), el proceso agotó los 30
segundos. El informe registra stdout y stderr vacíos, código de salida
indisponible y ausencia de JSON validado. El conteo queda vacío en el CSV.
Esa corrida carecía de diagnóstico de arranque. SHA-256 del manifiesto de esa corrida:
`7caa54827deabc57dbe4deea9636b5460dc6b016c7b121d5b1d1f03cd83bdc85`.

| Evidencia | Conjunto | Resultado |
| --- | --- | --- |
| Parcial histórico | Cuatro herramientas distintas de la actual | Tres SAFE y una HIGH, con un hallazgo YARA registrado. |
| Grupo 4 | Solo `inspect_synthetic_lab` | Timeout. Conteo pendiente. |

Se leyó la evidencia histórica desde el disco. Su referencia URL quedó
fuera de la revisión. `baseline_parcial.json` conserva el SHA-256
`9898bfad135e0b4c2d09210f8572f53e94e37d79fa528e8f8989ca10e3687282`.
La línea base incluye una herramienta descrita como destructiva que recibió SAFE.
YARA evalúa coincidencias con sus reglas y SAFE no garantiza seguridad.

## Punto 53 · Skill y autoría

El integrante aportó el diseño de auditoría defensiva, las comprobaciones de
estructura y AST y la lista metodológica basada en arXiv:2605.11891. Su
propuesta distinguía el análisis por archivo de la revisión entre archivos.
La adaptación conserva la autoría declarada `urp-security-team`, la licencia
declarada Apache-2.0 y el propósito defensivo, y declara la versión 1.1.0.
El paquete de referencia no incluía un archivo de licencia independiente.

El paquete adaptado contiene `SKILL.md`, una lista en `references/` y el
auditor en `scripts/`. La comprobación local del formato Agent Skills
verifica YAML, nombre kebab-case de hasta 64 caracteres que coincide con la
carpeta, descripción no vacía de hasta 1024 caracteres y metadatos de texto.
Esta comprobación cubre el subconjunto usado por el paquete. La validación
por terceros y la importación en Claude quedan pendientes.

El auditor solo lee el paquete elegido bajo la raíz autorizada. Revisa el
Markdown principal, Python en `scripts/` y Markdown, texto o JSON en
`references/`. Aplica 128 KiB por archivo, 128 entradas y profundidad 4 en
las carpetas revisadas. Rechaza enlaces simbólicos, enlaces duros y puntos
de reanálisis. La comprobación de rutas presupone un árbol estable durante
la lectura. El auditor analiza los scripts como texto, sin ejecutarlos.
No usa red, variables sensibles ni validación dinámica. Las reglas del AST
producen indicadores para revisión, sin probar flujo de datos. El paquete
final produjo tres hashes y cero indicadores.

### Importación manual

En **Personalizar → Skills**, usar la opción de carga disponible en Claude Desktop Free.

1. **Solo instrucciones.** Seleccionar directamente `SKILL.md`, modalidad que ya
   permitió la cuenta del equipo. La carga individual incorpora sus instrucciones.
   El script y la lista de referencia se quedan en el paquete local.
2. **Paquete completo.** Si la interfaz admite ZIP, comprimir la carpeta
   `auditing-agent-skills-for-adaptive-leakage` con su estructura. Los nombres
   de entrada del ZIP deben ser relativos y usar `/`, sin barras invertidas,
   rutas absolutas ni un nivel adicional de carpetas. Revisar que el ZIP
   contiene `SKILL.md`, `references/proteus-five-axes-checklist.md` y
   `scripts/audit_skill_package.py` dentro de la carpeta de la skill.

Confirmar el nombre y la descripción visibles. Una captura acredita la
disponibilidad de las instrucciones. En esta intervención no se importó
ni activó la skill.

### Prompt de comprobación

Pegar el siguiente texto en el chat tras la importación manual. Los datos
resumen la corrida registrada sobre el laboratorio sintético.

> Aplica la skill auditing-agent-skills-for-adaptive-leakage a este resumen.
> El auditor local validó el frontmatter, revisó tres archivos y reportó cero
> indicadores. Cisco YARA agotó 30 segundos y su conteo quedó indeterminado.
> Indica qué comprobaciones se realizaron y qué quedó pendiente. Explica
> qué permite concluir el conteo observado. Usa solo este texto, sin acceso
> al sistema de archivos ni ejecución de scripts.

## Consolidación histórica

La implementación anterior reunía evidencia guardada de Cisco, el auditor y el contrato externo v1. Esa CLI se conserva en la etiqueta `v0.3.0-defensive-pipeline`. Los informes históricos conservan sus fuentes y el estado `proteus_integration: pending`. [Informe integrado](../05-pipeline-scanner-52/evidence/run-20261129T210236751009Z/report.json) · [Pipeline vigente](admision-mcp.md)

## Reproducción local

Desde la raíz del repositorio en PowerShell:

~~~powershell
Push-Location ./05-pipeline-scanner-52
& ../.venv/Scripts/python.exe -B -m unittest discover -s tests -v
Pop-Location
Push-Location ./06-skill-propia-53
& ../.venv/Scripts/python.exe -B -m unittest discover -s tests -v
Pop-Location
Push-Location ./03-lab-claude-recon-49-50
& ../.venv/Scripts/python.exe -B -m unittest discover -s tests -v
Pop-Location
& ./.venv/Scripts/python.exe -B ./06-skill-propia-53/auditing-agent-skills-for-adaptive-leakage/scripts/audit_skill_package.py
& ./.venv/Scripts/python.exe -B ./05-pipeline-scanner-52/pipeline.py --admit --scanner-timeout 60
~~~

Los códigos actuales se documentan en la [guía de admisión](admision-mcp.md). La validación histórica aprobó 12 pruebas del pipeline, 10 de la skill y 14 del laboratorio.

## Diagnóstico de estabilización 005

La instalación local 4.8.7 se verificó a partir de los metadatos del paquete
y su punto de entrada. Su código exige el objeto `{"tools":[...]}`;
el manifiesto anterior usaba una lista en la raíz. El adaptador conserva solo
las variables esenciales de Windows, deshabilita `load_dotenv()`, mantiene
el mapa de costes local y la configuración de telemetría desactivada, y
ejecuta desde el directorio del manifiesto con stdin cerrado. Los límites
admitidos son de 1 a 120 segundos. Se mantiene la captura separada y se
distinguen el error del proceso, el timeout y la respuesta JSON inválida.

1. El ejecutable resuelto en PATH agotó 30,016 s, con ambos canales vacíos
   y sin código de salida observado. El manifiesto corregido tiene SHA-256
   `25df8df47bdf918084880efd8af1560dd9681d19c64f3d32574ba4d70a1e8489`.
2. El intérprete de la instalación de Cisco ejecutó el mismo punto de entrada
   con una traza programada a los 8 s. La traza lo encontró bloqueado en
   `socket.accept()` dentro de `_fallback_socketpair`, al crear el canal
   interno de loopback del bucle Proactor de Windows. El diagnóstico agotó
   15,016 s. El bloqueo observado ocurre antes de analizar el manifiesto o
   iniciar YARA. Queda por confirmar si se reproduce fuera del entorno de Codex.

La traza y las corridas de ese diagnóstico se conservan como evidencia histórica.

[Corrida original](../05-pipeline-scanner-52/evidence/run-20261129T193140128978Z/report.json)
· [Informe nuevo](../05-pipeline-scanner-52/evidence/run-20261129T195105061872Z/report.json)
· [CSV](../05-pipeline-scanner-52/evidence/run-20261129T195105061872Z/metrics.csv)
· [SVG](../05-pipeline-scanner-52/evidence/run-20261129T195105061872Z/metrics.svg)
· [Traza de arranque](../05-pipeline-scanner-52/evidence/diagnostic-20261129T195158807523Z.json)

## Validación manual exitosa de Cisco MCP Scanner

Fecha: 29 de noviembre de 2026, 15:17 (Lima).

La ejecución manual desde PowerShell, fuera del entorno
de Codex, completó correctamente el análisis estático.

- Scanner: Cisco MCP Scanner 4.8.7.
- Analizador: YARA.
- Herramienta: inspect_synthetic_lab.
- Duración: 5.516 segundos.
- Código de salida: 0.
- Clasificación: SAFE.
- Hallazgos: 0.
- JSON: validado.
- Stderr: vacío.
- Timeout configurado: 60 segundos.

Evidencia:
../05-pipeline-scanner-52/evidence/run-20261129T201705850977Z/

Se conservan las ejecuciones anteriores con timeout
como evidencia del proceso de diagnóstico.

El resultado SAFE no constituye una certificación
de seguridad ni una garantía de ausencia de riesgos.

La integración funcional con Proteus permanece pendiente.
