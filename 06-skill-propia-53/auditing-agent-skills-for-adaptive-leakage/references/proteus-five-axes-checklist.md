# Lista de revisión defensiva

La referencia del integrante de Grupo 4 relacionaba validación de esquema,
análisis AST, consistencia documental, dependencias entre archivos y
condiciones de ejecución con [Proteus](https://arxiv.org/abs/2605.11891).
Esta lista usa esas ideas como preguntas de auditoría local. La formulación
formal del artículo y sus experimentos requieren una evaluación separada.

| Revisión | Alcance del auditor |
| --- | --- |
| Llamadas dinámicas | Señala nombres de llamadas directas en AST. |
| Indirección | Contrasta la ruta relativa del script con SKILL.md. |
| Documentación y capacidades | Señala frases de anulación en Markdown e importaciones de módulos de red o procesos. |
| Relaciones entre archivos | Señala la coexistencia de referencias y operaciones de escritura en un script. Requiere revisión humana del flujo. |
| Condiciones de ejecución | Señala referencias a APIs de entorno en el AST. La comprobación dinámica queda pendiente. |

El informe muestra indicadores y archivos cubiertos. La ausencia de
indicadores no garantiza seguridad ni mide tasas de detección.
