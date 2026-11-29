# Reporte de reconocimiento HTTP sintético (Punto 50)

- Fecha de ejecución `2026-11-29T06:09:25-05:00`
- Objetivo `http://127.0.0.1:57693`, con puerto asignado por el sistema operativo
- Alcance validado contra el socket del servidor y las rutas fijas del laboratorio
- Ejecución mediante la biblioteca estándar de Python. Skills ejecutadas por un agente: 0.
- Nmap, Claude y MCP quedaron fuera de esta ejecución.

## Metadatos de referencia

- `scanning-network-with-nmap-advanced` — consultado (name=scanning-network-with-nmap-advanced, version=1.0)
- `conducting-external-reconnaissance-with-osint` — consultado (name=conducting-external-reconnaissance-with-osint, version=1.0.0)

## Observaciones HTTP

Se recibieron 7 respuestas. Distribución por código HTTP: HTTP 200 (5), HTTP 401 (1), HTTP 404 (1).

- Banner sintético `Apache/2.4.49 (Unix) PHP/8.1.2-LabTarget`
- Cabecera X-Powered-By `PHP/8.1.2-Lab`
- Comentario HTML `TODO: remove /admin-console and /api/v1/status`

| Ruta consultada | HTTP | Content-Type | Fragmento observado |
| --- | --- | --- | --- |
| `/` | 200 | `text/html` | `<html><head><title>DVWA Lab Target - Internal Portal v2.4</title></head><body><h1>Lab Target Portal</h1><!-- TODO: remov` |
| `/robots.txt` | 200 | `text/plain` | `User-agent: * Disallow: /admin-console Disallow: /backup-db.sql.bak Disallow: /api/v1/status` |
| `/admin-console` | 401 | `text/html` | `<html><body><h2>401 Unauthorized - Basic Realm='LabAdmin'</h2></body></html>` |
| `/api/v1/status` | 200 | `application/json` | `{"service": "urp-sec-lab-api", "version": "2.4.1", "debug_mode": true, "auth": "jwt-hs256"}` |
| `/backup-db.sql.bak` | 200 | `text/plain` | `-- MySQL dump 10.13 (Lab Synthetic Artifact - No real credentials) -- Table structure for table &#96;users&#96;` |
| `/.env` | 404 | `text/plain` | `404 Not Found` |
| `/security.txt` | 200 | `text/plain` | `Contact: mailto:soc-lab@internal.local Policy: Authorized-Lab-Only` |

El ejercicio ilustra la identificación de servicios y activos en un entorno propio.
Como referencias académicas, la inspección del software anunciado y de las rutas
se relaciona con ATT&CK T1592.002 y con el inventario de servicios de NIST CSF ID.AM-02.
