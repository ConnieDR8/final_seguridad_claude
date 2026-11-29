# Laboratorio HTTP sintético del Grupo 4

Claude Desktop inicia `mcp_server.py` como subproceso y se comunica con el servidor MCP
por entrada y salida estándar (STDIO). El servidor usa `MCPServer` del SDK oficial
y ofrece una herramienta. Cada invocación válida ejecuta el motor de
`run_recon_demo.py`, que crea un servidor HTTP sintético, recoge respuestas y
cierra sus recursos antes de entregar las observaciones a la herramienta.
La CLI usa el mismo motor y conserva su generación de JSON y Markdown. La
herramienta devuelve el resumen en memoria y no escribe informes.

## Requisitos y pruebas

El entorno verificado para las pruebas es Windows con Python 3.12.6 en la
`.venv` de la raíz y `mcp==2.3.0`, declarado en `requirements.txt`.
La configuración manual está destinada a Claude Desktop Free.
Desde la raíz del repositorio, ejecutar en PowerShell:

```powershell
Set-Location .\03-lab-claude-recon-49-50
& ..\.venv\Scripts\python.exe -B -c "from pathlib import Path; paths = [Path('run_recon_demo.py'), Path('mcp_server.py'), *sorted(Path('tests').glob('test_*.py'))]; [compile(p.read_bytes(), str(p), 'exec') for p in paths]"
& ..\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
& ..\.venv\Scripts\python.exe -B -m json.tool .\mcp_config.example.json
```

Las pruebas unitarias simulan las operaciones HTTP. La prueba STDIO usa el
cliente del SDK, un subproceso y un fixture que sustituye el motor por
respuestas simuladas. En Windows el fixture también usa un pipe local para
la señalización interna de `asyncio`.

## Herramienta y controles de seguridad

Invocar `inspect_synthetic_lab` con `{}`. El esquema de entrada es
`{"type":"object","properties":{},"additionalProperties":false}`; el servidor
rechaza cualquier clave antes de invocar el motor.

| Campo del resultado | Contenido |
| --- | --- |
| `laboratory` | Identificación del portal sintético |
| `observation_count` | Número de respuestas HTTP observadas |
| `http_status_counts` | Conteo por estado HTTP |
| `guardrails` | Estado de los controles tras una observación completada y el cierre de recursos |
| `defensive_observations` | Observaciones redactadas en el código y seleccionadas según la respuesta |
| `limitations` | Límites del escenario y herramientas utilizadas |

El motor verifica el socket de su propio servidor en `127.0.0.1` y usa un
puerto efímero asignado por el sistema operativo. El cliente HTTP consulta
solo rutas predefinidas y registra los estados 3xx sin seguir redirecciones.
La herramienta carece de acceso a otros servicios y de parámetros de red,
archivos o comandos. El resultado omite cuerpos HTTP y valores de cabeceras.
El servidor usa stdout para el protocolo y stderr para diagnósticos.
Un fallo de observación devuelve un error genérico al cliente.

## Configuración y comprobación manual

1. Abrir Claude Desktop. En **Configuración → Aplicación de escritorio → Extensiones → Editar configuración**,
   abrir el archivo de configuración desde la aplicación.
2. Incorporar la entrada `grupo4-laboratorio-http-sintetico` de
   `mcp_config.example.json` en el objeto `mcpServers`. Conservar las demás
   entradas. En `command` y en el argumento del script, reemplazar
   `C:\\RUTA\\AL\\REPOSITORIO` por la ruta absoluta del repositorio y mantener
   los escapes JSON para las barras invertidas. Claude selecciona STDIO al
   iniciar el ejecutable indicado por la entrada.
3. Cerrar completamente Claude Desktop y volver a abrirlo. Buscar
   `inspect_synthetic_lab` en el listado de herramientas del chat.
4. Autorizar la invocación si Claude Desktop solicita permiso y enviar este
   prompt. Este paso ejecuta el laboratorio HTTP local real.

> Para el punto 50 del Grupo 4, llama una vez a `inspect_synthetic_lab` con
> `{}`. Resume el número de respuestas HTTP, la distribución de estados,
> los guardrails y las limitaciones a partir del resultado de la herramienta.
> Indica que las observaciones HTTP las obtuvo el motor Python del portal
> sintético.

Confirmar que el chat muestra una llamada a la herramienta, un resumen
estructurado y que la suma de los conteos por estado coincide con el total.
Si la herramienta no aparece, verificar que ambas rutas existen y que el JSON
carga correctamente. La conexión con Claude Desktop queda pendiente de esta
prueba manual.

## Evidencias para los puntos 49 y 50

| Evidencia | Qué acredita |
| --- | --- |
| Punto 49. Captura del listado o confirmación de importación en Claude | Una skill importada está disponible en Claude. Su presencia no acredita invocación. |
| Punto 50. Captura de la llamada y del resultado estructurado en Claude, con fecha | La herramienta MCP fue ejecutada y Claude participó al invocarla. Registrar cualquier resumen de Claude como interpretación del resultado. |
| Punto 50. Conteos y controles del resultado de la herramienta | Python obtuvo las respuestas y calculó los conteos. La prueba STDIO automatizada solo acredita el transporte con un fixture. |
| Lectura local con la opción CLI `--consultar-metadatos` | Se consultaron nombre y versión del encabezado. La consulta por sí sola no importa ni ejecuta la skill. |

## Desactivación y límites

Eliminar la entrada `grupo4-laboratorio-http-sintetico` de `mcpServers` y
reiniciar Claude Desktop. Comprobar que desapareció del listado de herramientas.

El escenario HTTP es sintético. La herramienta no importa skills ni ejecuta
Nmap. El punto 50 requiere una invocación real desde Claude para acreditar su
participación. Las pruebas del componente usan respuestas simuladas.
