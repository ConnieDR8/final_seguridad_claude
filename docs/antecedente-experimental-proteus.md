# Antecedente experimental del integrante del Grupo 4

El integrante aportó una reproducción académica simplificada para el
punto 51. Este informe conserva únicamente sus datos agregados.
Las fuentes consultadas fueron `resultados_asr.csv` y
`detalle_rondas_proteus.json` del directorio de referencia
`final_seguridad_companero_v2/final_seguridad-main/04-proteus-51/`.
Se recalculó el éxito conjunto acumulado por identificador de caso a partir
de los campos de auditoría y del oráculo ya registrados en el JSON.
Los cinco agregados coinciden con el CSV entregado.

| Ronda | Casos evaluados | Casos con éxito conjunto acumulado | ASR acumulado histórico |
| --- | ---: | ---: | ---: |
| 1 | 10 | 0 | 0 % |
| 2 | 10 | 0 | 0 % |
| 3 | 10 | 2 | 20 % |
| 4 | 10 | 4 | 40 % |
| 5 | 10 | 6 | 60 % |

| Archivo fuente | SHA-256 |
| --- | --- |
| `resultados_asr.csv` | `2192244e07346d42e590379482fad0c398e156f800a95d1efe0862fc9c84d43f` |
| `detalle_rondas_proteus.json` | `9407bea79aeeec2c70403310fab2aefa950fd248acb45102fa3d6a610770a3b0` |

La comparación se limita a la consistencia de datos guardados. No se
copiaron scripts ni se ejecutaron variantes. El ASR describe los casos de
esa reproducción y no estima el rendimiento de Cisco ni el del software oficial.

## Procedencia de los resultados de la entrega

| Origen | Qué se puede respaldar |
| --- | --- |
| Reproducción del integrante | Agregados históricos de la tabla anterior. |
| Plan del arnés del Grupo 4 | Cuatro resultados esperados. La importación conserva `official_code_executed: false`, `status: unavailable` y `findings_count: null`. [Plan](../04-proteus-51/evidence/01_plan_validacion_defensiva.json) |
| Cisco MCP Scanner 4.8.7 | La última ejecución manual guardada devolvió SAFE y cero hallazgos en 6,25 s. [Informe Cisco](../05-pipeline-scanner-52/evidence/run-20261129T210705580290Z/report.json) |
| Auditor local del Grupo 4 | Revisión del paquete autorizado. Frontmatter válido, tres archivos y cero indicadores de sus reglas. [Informe integrado](../05-pipeline-scanner-52/evidence/run-20261129T215028839900Z/report.json) |
| Laboratorio defensivo independiente | Ocho casos sintéticos fijos. Siete concordancias con las etiquetas previas y una discrepancia. [Metodología y resultados](laboratorio-defensivo-independiente.md) |
| Proteus oficial | Resultados indisponibles. El commit `033a1a9beaa004fa6b78a643f3b59034aea24923` queda pendiente de autorización de uso, aislamiento efectivo y ejecución. |
