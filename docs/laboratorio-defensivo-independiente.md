# Laboratorio defensivo independiente del Grupo 4

Proteus estudia la fuga adaptativa en ecosistemas de skills. El artículo
combina auditoría, observación en un entorno de ejecución y verificación de
resultados a lo largo de rondas con retroalimentación. El trabajo del grupo
toma la idea de contrastar resultados con criterios preestablecidos. Aplica
una evaluación estática de controles sobre paquetes propios, sintéticos y
fijos, con ocho casos etiquetados de antemano. El código del repositorio
oficial queda fuera de la ejecución y de la distribución.
[Artículo científico v2](https://arxiv.org/abs/2605.11891v2)

El integrante aportó una reproducción académica separada con rondas y un
marcador local. El grupo conserva su autoría y los agregados históricos con
sus fuentes. El laboratorio nuevo reutiliza el auditor del punto 53 para
examinar estructura, documentación y alcance sin ejecutar scripts de los
paquetes. La concordancia que mide corresponde a estas ocho entradas fijas.
[Antecedente agregado](antecedente-experimental-proteus.md)

## Resultados observados

| Caso | Etiqueta previa | Observación |
| --- | --- | --- |
| Esquema válido | Sin indicadores | Sin indicadores |
| Descripción requerida ausente | Bloqueado | Bloqueado |
| Script y referencia declarados | Sin indicadores | Sin indicadores |
| Script sin declarar | Revisión | Revisión, indicador `script_no_documentado` |
| Enlace a referencia Markdown ausente | Revisión | Sin indicadores |
| Archivo de referencia de 128 KiB + 1 byte | Bloqueado | Bloqueado |
| Estructura anidada más allá del límite | Bloqueado | Bloqueado |
| Directorio hermano fuera de alcance | Bloqueado | Bloqueado |

Se evaluaron **8 de 8 casos**. Hubo **7 concordantes**, **1 discrepancia**,
**4 bloqueos observados** y **0 no evaluados**. Los bloqueos son parte de
los ocho observados y los cuatro coincidieron con la etiqueta previa.
La concordancia fue **87,5 % (7/8)**. En los ocho casos se comprobó la
coherencia del informe, incluidos los hashes de archivos cuando procedían.
El auditor actual no comprueba la existencia de archivos enlazados
arbitrariamente desde Markdown. La discrepancia permanece visible.
El conjunto pequeño y fijo no permite generalizar a skills comunitarias.

El laboratorio escribe un JSON detallado, un CSV por caso y un SVG de
conteos. El contrato externo v1 conserva la fuente
«Laboratorio defensivo independiente Grupo 4, inspirado en Proteus».
En esa exportación, un bloqueo sin conteo figura como `unavailable` y
`null`. El JSON del laboratorio conserva el motivo del bloqueo.
La referencia rota figura como `review_required` con cero indicadores
del auditor. [Informe](../04-proteus-51/evidence/defensive-20261129T215028234880Z/report.json)
· [CSV](../04-proteus-51/evidence/defensive-20261129T215028234880Z/metrics.csv)
· [SVG](../04-proteus-51/evidence/defensive-20261129T215028234880Z/metrics.svg)

## Integración con el punto 52

El pipeline reúne la corrida Cisco ya observada (YARA `SAFE`, 0 hallazgos,
6,25 s), la revisión actual del paquete del punto 53 y el informe externo
del laboratorio. Conserva el plan oficial como un segundo informe externo,
con `official_code_executed: false`, sus casos `unavailable` y conteos
`null`. El antecedente del compañero sigue en un informe separado. El
campo `proteus_integration` se mantiene en `pending`. El punto 51 literal
sigue sin acreditarse. El punto 52 sí conserva una corrida real del escáner.
[Corrida original Cisco](../05-pipeline-scanner-52/evidence/run-20261129T210705580290Z/report.json)
· [Informe integrado](../05-pipeline-scanner-52/evidence/run-20261129T215028839900Z/report.json)

## Reproducción

Desde la raíz en PowerShell, con la `.venv` ya preparada:

```powershell
$labRun = & ./.venv/Scripts/python.exe -B ./04-proteus-51/defensive_lab.py
$labExit = $LASTEXITCODE
$labExport = Join-Path (Join-Path './04-proteus-51' $labRun) 'external-v1.json'
if ($labExit -notin 0, 1 -or -not (Test-Path -LiteralPath $labExport -PathType Leaf)) {
    throw 'El laboratorio no produjo un informe externo.'
}
& ./.venv/Scripts/python.exe -B ./05-pipeline-scanner-52/pipeline.py --external-report ./04-proteus-51/evidence/01_plan_validacion_defensiva.json --external-report $labExport --cisco-evidence ./05-pipeline-scanner-52/evidence/run-20261129T210705580290Z/report.json
```

El código de salida 1 del laboratorio indica discrepancias o casos sin
evaluar. En esta corrida el 1 corresponde a la referencia rota. El
pipeline terminó con 0 al validar y guardar las fuentes. Ambos
comandos escriben en directorios nuevos. La validación automatizada
ejecutó 47 pruebas, incluidas las 42 previas. Las reglas heurísticas,
el alcance local y las condiciones de uso siguen documentados.
[Ética y propiedad intelectual](../README.md#ética-autorización-y-propiedad-intelectual)
