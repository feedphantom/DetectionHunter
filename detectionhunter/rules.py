"""Eleven transparent hypotheses: nine per-event rules plus two temporal
correlations (DH-010 and DH-011, evaluated in correlation.py).  Not a
Sigma engine or an incident verdict."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .powershell import extract_encoded_arguments


def basename(value: str) -> str:
    return str(value or "").replace("/", "\\").rsplit("\\", 1)[-1].casefold()


def event_is(event: dict, sysmon=(), windows=()) -> bool:
    number = event.get("event_id")
    provider = event.get("provider", "").strip().casefold()
    channel = event.get("channel", "").strip().casefold()
    source = provider or channel
    if number in sysmon:
        return not source or source in {"sysmon", "microsoft-windows-sysmon", "microsoft-windows-sysmon/operational"}
    if number not in windows:
        return False
    if not source:
        return True
    if number == 7045:
        return source in {"service control manager", "microsoft-windows-servicecontrolmanager"} if provider else channel == "system"
    return source in {"microsoft-windows-security-auditing", "security"}


def process(event: dict) -> bool:
    return event_is(event, (1,), (4688,))


POWERSHELL_IMAGES = {"powershell.exe", "pwsh.exe", "powershell", "pwsh"}
OFFICE_IMAGES = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe"}
INTERPRETER_IMAGES = {"cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe"}


def encoded_ps(event: dict) -> str:
    if process(event) and basename(event.get("image", "")) in POWERSHELL_IMAGES:
        if extract_encoded_arguments(event.get("command_line", "")):
            return "command_line: PowerShell con argumento de comando codificado; evidencia decodificada localmente como texto, sin ejecutar / PowerShell encoded command flag and payload; decoded locally as text evidence, never executed."
    return ""


def rundll_remote(event: dict) -> str:
    if process(event) and basename(event.get("image", "")) == "rundll32.exe":
        if re.search(r"(?i)javascript\s*:|https?://|\\\\[^\\\s]+\\", event.get("command_line", "")):
            return "command_line: rundll32 referencia JavaScript, URL o ruta UNC / references JavaScript, a URL or UNC path."
    return ""


def office_child(event: dict) -> str:
    if process(event) and basename(event.get("parent_image", "")) in OFFICE_IMAGES:
        if basename(event.get("image", "")) in INTERPRETER_IMAGES:
            return "parent_image + image: aplicación Office inicia intérprete o binario de ejecución / Office starts an interpreter or execution utility."
    return ""


def run_key(event: dict) -> str:
    if event_is(event, (12, 13, 14)) and re.search(r"(?i)\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\run(?:once)?(?:\\|$)", event.get("target_object", "")):
        return "target_object: modificación de clave Run/RunOnce / Run or RunOnce autostart key change."
    return ""


SENSITIVE_PATH = re.compile(r"(?i)\\users\\public\\|\\appdata\\|\\windows\\temp\\|%temp%|\\\\[^\\\s]+\\|(?:powershell|pwsh|cmd|mshta)\.exe")


def service_path(event: dict) -> str:
    if event_is(event, windows=(4697, 7045)) and SENSITIVE_PATH.search(event.get("service_image", "")):
        return "service_image: servicio instalado desde ruta modificable, UNC o intérprete / service image uses a writable path, UNC or interpreter."
    return ""


def task_action(event: dict) -> str:
    if event_is(event, windows=(4698,)) and re.search(r"(?i)<Hidden>\s*true\s*</Hidden>|\\\\[^\\\s<]+\\|(?:powershell|pwsh|mshta|wscript|cscript)\.exe", event.get("task_content", "")):
        return "task_content: tarea creada oculta, con ruta UNC o intérprete de scripts / task is hidden or references UNC/script execution."
    return ""


def remote_admin(event: dict) -> str:
    if not process(event):
        return ""
    image = basename(event.get("image", ""))
    command = event.get("command_line", "")
    if image == "sc.exe" and re.search(r"(?i)\\\\[^\s\\]+\s+create\b", command):
        return "command_line: sc crea un servicio en host remoto / sc remote service creation syntax."
    if image == "schtasks.exe" and re.search(r"(?i)(?:^|\s)/create(?:\s|$)", command) and re.search(r"(?i)(?:^|\s)/s\s+\S+", command):
        return "command_line: schtasks /create y /s para host remoto / remote scheduled task creation syntax."
    return ""


def logs_cleared(event: dict) -> str:
    if event_is(event, windows=(1102,)):
        return "event_id: 1102 indica borrado del registro de auditoría / audit log cleared."
    if event.get("event_id") == 104 and "eventlog" in event.get("provider", "").casefold():
        return "event_id + provider: EventLog 104 indica borrado de un registro / an event log was cleared."
    return ""


def lsass_access(event: dict) -> str:
    if event_is(event, (10,)) and basename(event.get("target_image", "")) == "lsass.exe":
        try:
            access = int(event.get("granted_access", ""), 0)
        except ValueError:
            return ""
        # PROCESS_VM_READ (0x10), often also present in broader masks.
        if access & 0x10:
            return "target_image + granted_access: acceso a LSASS con PROCESS_VM_READ / LSASS access mask includes PROCESS_VM_READ."
    return ""


@dataclass(frozen=True)
class Rule:
    id: str
    title_es: str
    title_en: str
    severity: str
    description_es: str
    description_en: str
    requirements: str
    false_positives_es: str
    false_positives_en: str
    attack: str
    check: Callable[[dict], str]

    @property
    def attack_url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.attack.replace(".", "/") + "/"


EVENT_RULES = (
    Rule("DH-001", "PowerShell con comando codificado", "Encoded PowerShell command", "medium", "Indicador de ejecución que merece revisar su origen. El payload -enc se decodifica localmente (Base64/UTF-16LE) y se adjunta como evidencia de texto acotada y con secretos conocidos ocultos; nunca se ejecuta ni se interpreta.", "Execution pattern that warrants origin review. The -enc payload is decoded locally (Base64/UTF-16LE) and attached as bounded text evidence with known secret patterns redacted; it is never executed or interpreted.", "Sysmon 1 / Security 4688: Image, CommandLine", "Automatización, despliegues y administración legítima.", "Legitimate automation, deployments and administration.", "T1059.001", encoded_ps),
    Rule("DH-002", "Rundll32 con JavaScript o recurso remoto", "Rundll32 with JavaScript or remote resource", "high", "Uso de rundll32 con sintaxis o recurso que puede facilitar ejecución indirecta.", "Rundll32 syntax or resources that may support indirect execution.", "Sysmon 1 / Security 4688: Image, CommandLine", "Instaladores, componentes heredados y administración remota.", "Installers, legacy components and remote administration.", "T1218.011", rundll_remote),
    Rule("DH-003", "Office inicia intérprete o utilidad de ejecución", "Office starts an interpreter or execution utility", "high", "Relación padre-hijo que puede aparecer con macros y documentos maliciosos.", "Parent-child relationship sometimes associated with malicious documents and macros.", "Sysmon 1 / Security 4688: Image, ParentImage / ParentProcessName", "Macros aprobadas, complementos y automatización empresarial.", "Approved macros, add-ins and enterprise automation.", "T1204.002", office_child),
    Rule("DH-004", "Cambio en clave Run o RunOnce", "Run or RunOnce key change", "medium", "Cambio en ubicación de autoarranque; comprobar valor, firma y propietario.", "Autostart location change; review value, signature and owner.", "Sysmon 12/13/14: TargetObject", "Instalación y actualización de software legítimo.", "Legitimate software installation and updates.", "T1547.001", run_key),
    Rule("DH-005", "Servicio con ruta o ejecutor sensible", "Service with sensitive path or interpreter", "high", "Instalación de servicio cuyo binario está en ruta modificable, remota o usa intérprete.", "Installed service uses a writable or remote path, or an interpreter.", "Security 4697 / System 7045: ImagePath / ServiceFileName", "Agentes de soporte, instaladores y herramientas de gestión.", "Support agents, installers and management tools.", "T1543.003", service_path),
    Rule("DH-006", "Tarea creada con acción sensible", "Created task with sensitive action", "medium", "Tarea oculta o que referencia scripts o una ruta UNC. Revisar XML localmente.", "Hidden task or script/UNC action. Review task XML locally.", "Security 4698: TaskContent", "Tareas de mantenimiento, copias y administración.", "Maintenance, backup and administrative tasks.", "T1053.005", task_action),
    Rule("DH-007", "Creación remota de servicio o tarea", "Remote service or task creation", "medium", "Sintaxis de sc o schtasks dirigida a otro host; correlacionar con autenticación.", "sc or schtasks syntax targets another host; correlate with authentication.", "Sysmon 1 / Security 4688: Image, CommandLine", "Administración remota, distribución y orquestación autorizadas.", "Authorized remote administration, deployment and orchestration.", "T1021", remote_admin),
    Rule("DH-008", "Registro de eventos borrado", "Event log cleared", "medium", "Un borrado reduce la visibilidad; verificar mantenimiento y actor responsable.", "Clearing reduces visibility; verify maintenance and responsible actor.", "Security 1102 / Microsoft-Windows-Eventlog 104", "Rotación manual, laboratorio o mantenimiento autorizado.", "Manual rotation, labs or authorized maintenance.", "T1070.001", logs_cleared),
    Rule("DH-009", "Acceso de lectura a LSASS", "LSASS memory read access", "high", "La máscara de acceso contiene PROCESS_VM_READ; no demuestra extracción de credenciales.", "Access mask includes PROCESS_VM_READ; it does not prove credential extraction.", "Sysmon 10: TargetImage, GrantedAccess", "EDR, antivirus, herramientas de diagnóstico y seguridad.", "EDR, antivirus, diagnostic and security tools.", "T1003.001", lsass_access),
)
# DH-010 is not a per-event check: correlation.py evaluates it over the
# whole export.  Its check therefore never fires on a single event; the
# entry exists so the library, the enabled-rules selector and finding
# metadata share one catalogue.
CORRELATION_RULE = Rule(
    "DH-010",
    "Cadena Office → intérprete → conexión",
    "Office → interpreter → connection chain",
    "high",
    "Correlación temporal sencilla: Office inicia un intérprete y ese mismo intérprete conecta o resuelve DNS en el mismo host en 10 minutos. Requiere Computer, marcas con zona horaria y misma imagen (y ProcessGuid/ProcessId si ambos eventos los traen). Proximidad no es atribución ni prueba de documento malicioso.",
    "Simple temporal correlation: Office starts an interpreter and that same interpreter connects or resolves DNS on the same host within 10 minutes. Requires Computer, timezone-qualified timestamps and the same image (plus ProcessGuid/ProcessId when both events carry them). Proximity is not attribution or proof of a malicious document.",
    "Sysmon 1 / Security 4688 (Image, ParentImage, Computer, timestamp) + Sysmon 3/22 (Image, DestinationIp/DestinationHostname or QueryName, Computer, timestamp)",
    "Macros y complementos aprobados que actualizan datos, automatización empresarial y diagnósticos.",
    "Approved macros and add-ins fetching data, enterprise automation and diagnostics.",
    "T1204.002",
    lambda event: "",
)
# DH-011 is also a whole-export correlation, over Linux auth.log sshd
# failures.  Its check likewise never fires on a single event.
SSH_BRUTE_FORCE_RULE = Rule(
    "DH-011",
    "Posible fuerza bruta SSH (auth.log)",
    "Possible SSH brute-force pattern (auth.log)",
    "medium",
    "Al menos 10 autenticaciones SSH fallidas (líneas «Failed … for») desde la misma IP de origen contra el mismo host en 10 minutos. Las líneas «Invalid user» y de máximo de intentos cuentan como evidencia de apoyo, no como intentos, para no duplicar. Una aceptación posterior desde la misma IP eleva la severidad del hallazgo. Con marcas BSD/naive (sin año ni zona) solo se compara la ventana relativa dentro del archivo, sin inventar una hora absoluta. No demuestra compromiso ni atribuye la IP a un actor: NAT, escáneres y clientes mal configurados producen el mismo patrón.",
    "At least 10 failed SSH authentications ('Failed … for' lines) from the same source IP against the same host within 10 minutes. 'Invalid user' and maximum-attempts lines count as supporting evidence, not as attempts, to avoid double counting. A later acceptance from the same IP raises the finding severity. With BSD/naive timestamps (no year or zone) only the relative window inside the file is compared, without inventing an absolute time. It does not prove compromise or attribute the IP to an actor: NAT, scanners and misconfigured clients produce the same pattern.",
    "Linux auth.log/secure: sshd Failed password/publickey lines with host, source IP and timestamp (ISO with zone, or BSD/naive for a relative window)",
    "Escáneres de vulnerabilidades, NAT o proxy que agrega a muchos usuarios, clientes con credenciales caducadas reintentando y pruebas autorizadas.",
    "Vulnerability scanners, NAT or a proxy aggregating many users, clients retrying with stale credentials and authorized testing.",
    "T1110",
    lambda event: "",
)
RULES = EVENT_RULES + (CORRELATION_RULE, SSH_BRUTE_FORCE_RULE)
RULE_BY_ID = {rule.id: rule for rule in RULES}
