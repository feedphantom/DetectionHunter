"""Keep deletion of saved local runs consistent with the shared search index."""
from __future__ import annotations

from .history import clear_history, get_run, list_runs


def clear_history_and_index(keep_ids=()) -> int:
    identifiers = {item['id'] for row in list_runs() for item in get_run(row['id']).get('findings', [])}
    identifiers.difference_update(keep_ids)
    removed = 0
    try:
        from hunter_bridge import remove_search_items
    except ImportError:
        pass
    else:
        # Associated copies imported into CaseHunter have their own producer
        # and case identity and remain part of that case's evidence.
        removed = remove_search_items('DetectionHunter', ids=sorted(identifiers), case_id='')
    clear_history()
    return removed
