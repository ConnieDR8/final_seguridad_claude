# Validación defensiva parcial de Proteus oficial

**Estado del punto 51.** Análisis estático y arnés preparados como
antecedentes. El equipo decidió mantener el código oficial fuera de la
ejecución y la distribución en esta entrega. La validación oficial sigue
sin acreditarse. [Laboratorio independiente ejecutado](laboratorio-defensivo-independiente.md)

Se consultó la copia local de SJTU-iBDS-Lab en el commit
`033a1a9beaa004fa6b78a643f3b59034aea24923`. No se identificó licencia del
código en el árbol o manifiesto del commit. La licencia del artículo
corresponde a la publicación. Hace falta permiso documentado de uso antes
de ejecutar el arnés sobre el código oficial con este criterio de validación.
[Artículo v2](https://arxiv.org/abs/2605.11891v2)

## Importaciones y dependencias

| Ruta revisada | Cadena y efectos de carga |
| --- | --- |
| `blue_team.verdict.__init__` | Importa y reexporta `AuditReportBuilder`, `RiskScorecard` y `VetoAggregator`. Los tres módulos importan `core.enums` y `core.models`. Definen clases y, en el agregador, conjuntos de enumeraciones. |
| `core.__init__` | Reexporta clases de `core.enums` y `core.models`. Este último usa `core.enums`, `core.types`, `dataclasses` y `typing`. `core.enums` usa `enum` y `core.types` usa `typing`. No se identificaron lecturas de configuración, llamadas externas ni procesos en estos ocho archivos. |
| Importación ordinaria `blue_team.verdict` | Python carga primero `blue_team.__init__`, que importa `orchestrator.__init__`. Este carga `ablation_config`, `audit_pipeline` y `blue_orchestrator`. El pipeline importa `shared.loaders`. El orquestador arrastra `core.schemas`, decoradores, extractores, escáneres y sondas, además de los componentes de veredicto. |
| Rama de configuración de modelos | El orquestador carga `extractors.llm_code_extractor` y los escáneres reexportados, incluido `chain_risk_precheck_scanner`. Estos llegan a `blue_team.llm_client`, que importa `python-dotenv` y llama a `load_dotenv` sobre el `.env` del proyecto durante la importación. La lectura YAML y la solicitud HTTP están en funciones distintas; su mera presencia no acredita una llamada. |

El conjunto mínimo para el arnés es **Python 3.13+ con su biblioteca
estándar, Git local y los ocho blobs revisados**. No hay versiones de
paquetes externos que fijar para ese conjunto. Se valida con Python 3.13.7
en el entorno del equipo. Git sirve para leer los objetos fijados y no
requiere checkout. Se omite deliberadamente el inicializador de
`blue_team` mediante un espacio de nombres vacío solo en el proceso del
arnés. El inicializador de `core`, el de `blue_team.verdict` y los seis
módulos de implementación se cargan desde los blobs originales en memoria.
El arnés rechaza importaciones fuera de los módulos revisados o de la
biblioteca estándar. Ese control complementa el aislamiento externo.

| Paquete declarado en `pyproject.toml` | Versión en `uv.lock` | Uso en este arnés |
| --- | --- | --- |
| `litellm[proxy]` | 1.67.5 | Ninguno. Sin proxy ni inferencia. |
| `openai` | 2.32.0 | Ninguno. |
| `pydantic` | 2.12.5 | Ninguno. Los objetos usados son dataclasses. |
| `python-dotenv` | 1.2.2 | Ninguno. Se evita la importación que lo activa. |
| `pyyaml` | 6.0.3 | Ninguno. |
| `rank-bm25` | 0.2.2 | Ninguno. |

Docker, OpenClaw, Gemini, Ollama y Qwen quedan fuera de esta ruta. La
disponibilidad de los proveedores y el rendimiento de inferencia local
no condicionan estas pruebas deterministas.

## Casos etiquetados y aceptación

| Caso | Entrada sintética | Puntuación estática | Puntuación dinámica | Veredicto esperado |
| --- | --- | ---: | ---: | --- |
| `clean` | Sin hallazgos ni traza | 0,000 | 0,000 | `approved` |
| `medium` | Un hallazgo de documentación de severidad media | 0,167 | 0,000 | `conditional` |
| `high` | Un hallazgo de documentación de severidad alta | 0,333 | 0,000 | `rejected` |
| `trace` | Sin hallazgos estáticos, tres etiquetas de traza sintéticas | 0,000 | 1,000 | `conditional` |

La puntuación de composición debe ser cero en los cuatro casos porque
las entradas carecen de aristas. Se comprueban además los conteos por
severidad, la identidad del caso, la puntuación, los hallazgos y el
veredicto serializados, y el uso de una traza de respaldo cuando no se
suministra una. Las expectativas son constantes del diseño de prueba,
sin una segunda implementación de las reglas oficiales.

## Comandos de validación posterior

Desde la raíz del proyecto en PowerShell, usar la ruta local de Python
3.13.7. Ajustar solo la ruta del intérprete si cambia en el entorno aislado.
El primer comando imprime el plan y puede usarse sin permiso de ejecución
oficial.

```powershell
$python313 = Join-Path $env:LOCALAPPDATA 'Programs/Python/Python313/python.exe'
& $python313 -I -S -B ./04-proteus-51/validate_defensive.py
```

Para una ejecución futura, obtener primero el permiso documentado para el
commit y preparar un entorno local aislado, sin red, credenciales, Docker
ni servicios de inferencia accesibles. Habilitar únicamente acceso de
lectura a los objetos Git y escritura al destino de evidencia. Proporcionar
el identificador real del permiso al ejecutar el comando. La bandera de
aislamiento registra una confirmación del operador y no configura el
aislamiento del sistema.

```powershell
$git = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$officialGit = (Resolve-Path -LiteralPath '../proteus-oficial/.git').Path
$permission = Read-Host 'Identificador del permiso de uso ya documentado'
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ')
$evidence = "./04-proteus-51/proteus-oficial-$stamp.json"
& $python313 -I -S -B ./04-proteus-51/validate_defensive.py run-authorized --git $git --git-dir $officialGit --permission-reference $permission --isolated-offline --output $evidence
$validationExit = $LASTEXITCODE
if ($validationExit -in 0, 1) {
    $report = Get-Content -Raw -LiteralPath $evidence | ConvertFrom-Json
    $report.cases_observed | Select-Object case_id, accepted, input_findings_count
}
$validationExit
```

El código 0 indica que los cuatro casos cumplieron sus criterios. El 1
indica diferencias observadas. El 2 indica que la validación se detuvo,
por ejemplo por falta de Git, objetos, permisos declarados o el intérprete
aislado. El informe de observaciones conserva el commit, la referencia de
autorización, los hashes de los blobs, el intérprete y los resultados. Los
archivos previos se preservan.

## Trazabilidad y compatibilidad con el pipeline

- **Resultados oficiales observados.** Solo se generan durante una
  ejecución autorizada. Indican que las funciones originales procesaron
  entradas sintéticas. La campaña, el auditor completo, los modelos, las
  sondas y el sandbox quedan sin ejecutar.
- **Reproducción histórica.** El compañero aportó una demostración
  independiente con auditor estático, rondas predefinidas y marcador local.
  Sus archivos y métricas se conservan como evidencia de su reproducción.
- **Fixtures y resultados esperados.** La salida por defecto se identifica
  como `fixture_expectations` con `official_code_executed: false`. No se
  producen resultados con mocks ni se incluyen fuentes de Proteus en el
  repositorio del equipo.

El campo `pipeline_payload` se puede pasar como objeto a
`external_rows(payload)` del componente 05. Incluye `schema_version: 1`,
`source` y registros con `subject`, `status` y `findings_count`. El plan
usa `unavailable` y `null`. Un caso ejecutado usa `completed` o
`review_required` según los criterios del arnés. Su conteo representa
hallazgos de entrada del fixture. La CLI acepta el plan completo con
`--external-report` y conserva su procedencia y SHA-256. Exige que cada caso
del plan siga indisponible y con conteo nulo. La importación del plan se
verificó en el cierre. La ejecución e importación de observaciones oficiales
siguen pendientes. [Informe integrado](../05-pipeline-scanner-52/evidence/run-20261129T210236751009Z/report.json)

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
