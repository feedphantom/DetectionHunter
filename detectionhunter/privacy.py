"""Minimized, bounded output evidence. This is not a DLP guarantee."""
import re

SAFE_FIELDS = ("event_id", "provider", "channel", "timestamp", "computer", "image", "parent_image", "command_line", "query_name", "destination_ip", "destination_hostname", "source_ip", "hashes", "target_object", "details", "service_name", "service_image", "task_name", "target_image", "granted_access", "process_id", "process_guid", "parent_process_id", "parent_process_guid", "destination_port", "protocol", "source_port", "auth_program", "auth_outcome", "auth_method", "log_format", "event_type", "signature", "category", "action", "url", "file_name", "vendor", "product", "severity_label")


def safe_text(value, limit: int = 1200) -> str:
    text = str(value).replace("\x00", "")
    text = re.sub(r"(?i)(https?://)[^\s/@:]+:[^\s/@]+@", r"\1[REDACTED]@", text)
    text = re.sub(r"(?i)(\b(?:password|passwd|pwd|token|secret|api[_-]?key|client[_-]?secret|authorization)\b[\s:=]+)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)((?:^|\s)[-/](?:p|rp|password|token|secret)\s+)(?:\"[^\"]*\"|'[^']*'|\S+)", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)(\bBearer\s+)\S+", r"\1[REDACTED]", text)
    return text if len(text) <= limit else text[:limit] + "… [truncated]"


def evidence_event(event: dict) -> dict:
    return {field: safe_text(event[field]) if field != "event_id" else event[field]
            for field in SAFE_FIELDS if event.get(field) not in (None, "")}
