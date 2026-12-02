# DetectionHunter

Aplicación local de la Hunter Suite para revisar exportaciones de Windows y Sysmon, buscar indicadores y generar hipótesis explicables. UI en español e inglés. No necesita claves API ni conexión para analizar o usar la demo. Los enlaces de documentación solo se abren cuando el usuario los sigue.

Un hallazgo es una pista de investigación: no confirma una intrusión. Una coincidencia IoC no establece por sí sola que el indicador o el evento sean maliciosos. La ausencia de coincidencias no demuestra que un sistema esté limpio.

## Iniciar

Python 3.11 o posterior y dependencias de `requirements.txt`. Desde esta carpeta, en PowerShell:

```powershell
.\run.ps1
```

El lanzador prepara `.venv` e instala las dependencias en el primer arranque. Para iniciarlo manualmente con el entorno ya preparado:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8511
```

También puede utilizarse el lanzador suministrado con la aplicación. Mantén el servidor vinculado a localhost para uso local. No requiere permisos de administrador. No supervisa el sistema ni recopila telemetría por sí solo.

## Primer análisis

1. En **Análisis**, pulsa **Cargar y analizar demo**. La demo es sintética e inerte: solo se lee como texto.
2. En **Resultados**, verás 12 hallazgos sobre 14 eventos: tres coincidencias IoC y nueve hipótesis. Los primeros cuatro registros son controles sin hallazgos, incluidos valores parecidos que no deben coincidir.
3. Filtra por regla/severidad y selecciona un hallazgo. El detalle muestra archivo, número de registro, campo coincidente, explicación y proyección minimizada del evento.
4. Descarga los hallazgos visibles como CSV o `hunter.bundle/v1`. **Intercambio** permite descargar la ejecución completa e importar indicadores de otras aplicaciones de la suite.
5. Para datos reales, carga una exportación propia, pega indicadores opcionales y pulsa **Validar y analizar**. Una carga inválida conserva el resultado anterior y muestra un error.

En **Resultados** o **Intercambio**, **Añadir al expediente** permite elegir un expediente abierto publicado por CaseHunter y enviar los hallazgos visibles (o la ejecución completa en Intercambio). El envío queda guardado en la cola local aunque CaseHunter esté cerrado; se incorpora al abrirlo. Sus ID basados en contenido se mantienen, y los reenvíos al mismo expediente se deduplican. El estado de envío muestra entregas y errores. Si aún no hay expedientes, abre CaseHunter y crea uno.

Al producir un análisis o cargar un historial, DetectionHunter actualiza el índice local del Hub con hallazgos y evidencia minimizada. El índice y el inbox usan por defecto `HunterSuite/data/exchange.sqlite3` en la carpeta hermana; `HUNTER_SUITE_DIR` cambia esa carpeta. Descartar una sesión no elimina los resultados ya guardados en el historial, índice compartido ni expedientes.

## Enriquecimiento OSINT explícito

En **Resultados → Enriquecimiento OSINT explícito**, elige un indicador y pulsa **Consultar indicador elegido**. Solo el valor elegido se envía a la fuente pública indicada; analizar registros, cargar la demo o importar un bundle no lanza consultas externas. CIRCL y RIPEstat funcionan sin clave; AbuseIPDB requiere una API key. No se necesitan nuevas dependencias.

- [CIRCL Hashlookup](https://www.circl.lu/services/hashlookup/): consulta MD5, SHA-1 o SHA-256 en bases de archivos conocidos. Los metadatos, coincidencias y ausencias no son veredictos de malware. La evidencia conserva la atribución a CIRCL y sus fuentes.
- [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info): consulta prefijo anunciado y ASN de una IP pública. Aporta contexto de enrutamiento; no prueba reputación, propiedad del host ni atribución.
- [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint): consulta una IP pública IPv4/IPv6 con el endpoint CHECK. Muestra puntuación comunitaria de abuso (0–100), número de reportes y de informantes, último reporte, país y datos de red disponibles. Permite seleccionar una ventana de 1–365 días, inicialmente 30. Una puntuación de cero o ausencia de reportes no establece que una IP sea segura; el país corresponde al contexto de la IP y no atribuye al atacante.

Para AbuseIPDB, introduce una clave en el campo oculto de la consulta (solo durante la sesión) o configura la variable de entorno `ABUSEIPDB_API_KEY` antes de iniciar la app. Puedes obtenerla en tu [cuenta de AbuseIPDB](https://www.abuseipdb.com/account/api). La clave se envía únicamente en la cabecera `Key`; no se incorpora al hallazgo, la URL, el índice ni las exportaciones. Esta integración consulta reputación; no envía denuncias. La cuota depende de tu cuenta y un HTTP 429 se muestra como límite alcanzado, sin reintentos automáticos.

Se rechazan IP privadas, reservadas, locales y multicast antes de consultar. Nunca se visitan URLs de indicadores ni `.onion`; los dominios no se envían a estas fuentes. Se usa un GET a un endpoint HTTPS fijo, TLS verificado, sin redirecciones ni reintentos automáticos, timeout de ocho segundos y un máximo de 256 KiB de respuesta. Un 404 de CIRCL o RIPEstat se presenta como «sin coincidencia»; un error de AbuseIPDB no se convierte en una reputación ficticia. Los errores de red, TLS, cuota o formato se muestran sin crear resultados ficticios.

El contexto se añade a la ejecución como hallazgo `info`, sin verificar y con confianza sin valorar. Conserva consulta, fuente, endpoint, documentación y fecha. Se incluye en exportaciones y envíos a CaseHunter, y se indexa en el Hub. Permanece en la sesión; no modifica un historial que ya se había guardado antes de enriquecer. La misma consulta se reutiliza dentro de la ejecución: una nueva petición requiere marcar **Volver a consultar esta fuente**. Una respuesta idéntica mantiene su ID de contenido. Los tests usan fixtures simulados; la demo no consulta fuentes públicas.

## Formatos de entrada

Un archivo cada vez, hasta **10 MiB** y **25.000 registros**; cada campo admite hasta 32.768 caracteres y cada objeto hasta 16 niveles y 2.000 nodos. Codificación UTF-8 (con o sin BOM) o UTF-16 con BOM. Una entrada mal formada se rechaza; no se omiten silenciosamente filas JSONL/CSV incorrectas.

- **JSON:** un objeto de evento, lista de objetos, o lista bajo `Events`, `events`, `records`, `Records` o `value`.
- **JSONL / NDJSON:** un objeto por línea; se ignoran líneas vacías. Los errores identifican la línea.
- **CSV:** cabecera, separadores coma/punto y coma/tabulador y valores entrecomillados estándar. Cabeceras duplicadas y filas con distinto número de columnas se rechazan.
- **EVTX:** no se admite directamente. Exporta primero a uno de los formatos anteriores conservando los campos de EventData. El JSON de `Get-WinEvent | ConvertTo-Json` puede contener únicamente un mensaje o propiedades posicionales: esas representaciones no se transforman automáticamente en los campos Sysmon necesarios.

Se admiten campos planos (`EventID`, `Image`, `CommandLine`, `QueryName`...), `System`/`EventData`, `Event.System`/`Event.EventData`, `EventData.Data` como lista `{ "@Name": "Image", "#text": "..." }`, y varios alias ECS. Mira `examples/nested-event.json` y `examples/flat-events.csv`.

Objeto mínimo de ejemplo:

```json
{
  "System": {
    "EventID": 22,
    "Provider": {"Name": "Microsoft-Windows-Sysmon"},
    "TimeCreated": {"SystemTime": "2026-01-15T10:04:00Z"},
    "Computer": "DEMO-PC"
  },
  "EventData": {
    "Image": "C:\\Demo\\browser.exe",
    "QueryName": "example.test"
  }
}
```

Conserva proveedor y canal. Un proveedor conocido distinto del esperado impide aplicar la regla aunque comparta EventID. Si ambos faltan, se infiere Sysmon para los ID pequeños y se infiere Windows para los ID Security/System documentados; esto puede introducir ambigüedad. Los campos ausentes reducen cobertura y no son prueba de ausencia de actividad.

Las marcas temporales sin zona o no ISO se mantienen como texto en la evidencia, pero `event_at` se exporta vacío para evitar afirmar una hora UTC desconocida. Las marcas ISO con zona se normalizan a UTC; también se reconoce el formato PowerShell `/Date(milliseconds)/`.

## Indicadores

Hasta **2.000 indicadores** y 256.000 caracteres de texto. Admite dominios, IPv4/IPv6 y hashes MD5/SHA-1/SHA-256. Extrae candidatos de texto y URLs HTTP(S), normaliza mayúsculas, IDNA, punto DNS final, IPv6 y `example[.]test` / `hxxps://`. Una URL aporta su host, no una coincidencia de ruta completa. No se resuelven DNS ni se consultan reputaciones.

Las coincidencias son exactas sobre candidatos completos de campos normalizados (DNS/red, imágenes, comandos, hashes, registro, servicios y acciones de tareas). `example.com` no coincide con `sub.example.com`, `example.com.evil` ni `badexample.com`. `10.0.0.1` no coincide con `10.0.0.10`. No se admiten comodines, reglas regex introducidas por el usuario ni hashes parciales. La normalización no atribuye una familia de malware ni una campaña.

En **Intercambio**, solo se aceptan documentos `hunter.bundle/v1` validados. Se leen valores compatibles de `entities` y de `findings[].entity_values`; instrucciones o código en un paquete nunca se ejecutan. Tipos de entidad distintos de dominio/IP/hash no se convierten en indicadores por su etiqueta.

## Hipótesis disponibles

| ID | Hipótesis | Datos requeridos | ATT&CK |
|---|---|---|---|
| DH-001 | PowerShell con comando codificado | Sysmon 1 / Security 4688: Image, CommandLine | T1059.001 |
| DH-002 | Rundll32 con JavaScript, URL o UNC | Sysmon 1 / Security 4688: Image, CommandLine | T1218.011 |
| DH-003 | Office inicia intérprete o utilidad de ejecución | Sysmon 1 / Security 4688: Image, ParentImage | T1204.002 |
| DH-004 | Cambio en Run / RunOnce | Sysmon 12/13/14: TargetObject | T1547.001 |
| DH-005 | Servicio con ruta modificable, UNC o intérprete | Security 4697 / System 7045: ImagePath / ServiceFileName | T1543.003 |
| DH-006 | Tarea oculta o con ejecución de scripts / UNC | Security 4698: TaskContent | T1053.005 |
| DH-007 | Sintaxis de creación remota por sc / schtasks | Sysmon 1 / Security 4688: Image, CommandLine | T1021 |
| DH-008 | Registro borrado | Security 1102 / EventLog 104 | T1070.001 |
| DH-009 | Acceso a LSASS con PROCESS_VM_READ | Sysmon 10: TargetImage, GrantedAccess | T1003.001 |

La Biblioteca documenta requisitos, explicación y falsos positivos para cada regla. Administración, despliegues, macros aprobadas, EDR y herramientas de diagnóstico pueden activar estas hipótesis legítimamente.

Son nueve reglas propias y estáticas por evento; **no es un motor Sigma completo**. No hay correlación temporal entre hosts, correlación de autenticación, análisis de memoria, decodificación de PowerShell, ejecución de scripts, análisis de firmas ni parser general de mensajes XML/texto. La severidad es una prioridad orientativa estática. Los patrones no cubren todas las variantes u ofuscaciones.

Referencias primarias: [Sysmon y sus eventos](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [auditoría avanzada de Windows](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration), [evento de tarea 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698) y [MITRE ATT&CK](https://attack.mitre.org/).

## Persistencia y exportaciones

- Los registros originales solo residen en la sesión del proceso Streamlit. Nunca se ejecuta su contenido. No se escriben los originales a SQLite.
- La casilla **Guardar historial local** guarda hasta 20 ejecuciones con hallazgos, indicadores de entrada y evidencia minimizada. Está activada inicialmente y puede desactivarse antes del análisis. La demo no se guarda automáticamente.
- Base predeterminada: `data/history.sqlite3` bajo esta aplicación. Cambia la carpeta con `DETECTIONHUNTER_DATA_DIR`. Si la aplicación está en OneDrive, esa carpeta podría sincronizarse: usa una ruta local fuera de OneDrive cuando corresponda.
- La vista Resultados permite cargar o borrar historial y descartar los datos de sesión. Borrar historial también retira del índice compartido los ID de esos historiales; una casilla permite conservar los hallazgos de la sesión actual (activada inicialmente). Los hallazgos importados en CaseHunter permanecen en sus expedientes. El borrado no borra archivos de origen, descargas ni copias de seguridad.
- Se exporta una selección limitada de campos: no se incluyen el objeto original, datos de usuario, campos de credenciales ni el XML de tareas. Las cadenas están acotadas y ciertos patrones de contraseñas/tokens se ocultan. Este filtro no garantiza detectar todos los secretos posibles; revisa comandos, rutas, nombres de equipo y los indicadores antes de compartir.
- CSV protege valores que pudieran interpretarse como fórmulas. `hunter.bundle/v1` conserva las explicaciones, el campo coincidente, la procedencia y `entity_values` para que CaseHunter pueda importar los hallazgos.
- Para mantener el bundle por debajo del límite común, el análisis se detiene si un siguiente hallazgo excedería **5.000 hallazgos o 7 MiB de evidencia serializada**. La interfaz avisa explícitamente de análisis parcial y del número de eventos revisados; divide la entrada para completar la revisión. Un único evento puede producir varias coincidencias.

## Validación

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Las pruebas cubren formatos anidados y planos, CSV/JSONL inválidos, límites, normalización, límites exactos de IoC, nueve reglas con controles benignos, proveedores incompatibles, identidad estable de hallazgos, redacción, CSV, intercambio y SQLite. No utilizan red ni ejecutan comandos de eventos. Los ejemplos usan nombres y valores sintéticos; no representan una intrusión real.

English: Windows/Sysmon export triage with exact domain/IP/hash matching, nine explainable hypotheses, ES/EN UI, bounded evidence, local history, suite search indexing and durable delivery to CaseHunter. Analysis and the synthetic demo work offline. Optional CIRCL known-file and RIPEstat routing queries run only after an explicit button click; their results provide context, not malware verdicts or reputation. It does not natively parse EVTX or implement full Sigma semantics.
