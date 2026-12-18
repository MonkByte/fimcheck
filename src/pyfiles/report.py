from pyfiles.models import Change, EventType

## display tables

_ICONS: dict[EventType, str] = {
    EventType.CREATED:          "+",
    EventType.DELETED:          "-",
    EventType.MODIFIED:         "~",
    EventType.RENAMED:          "→",
    EventType.RENAMED_MODIFIED: "⇒",
    EventType.ACCEPTED:         "✓",
    EventType.UNREADABLE:       "?",
}

_LABELS: dict[EventType, str] = {
    EventType.CREATED:          "CREATED",
    EventType.DELETED:          "DELETED",
    EventType.MODIFIED:         "MODIFIED",
    EventType.RENAMED:          "RENAMED",
    EventType.RENAMED_MODIFIED: "RENAMED+MODIFIED",
    EventType.ACCEPTED:         "ACCEPTED",
    EventType.UNREADABLE:       "UNREADABLE",
}

_ANSI: dict[EventType, str] = {
    EventType.CREATED:          "\033[32m",   # green
    EventType.DELETED:          "\033[31m",   # red
    EventType.MODIFIED:         "\033[33m",   # yellow
    EventType.RENAMED:          "\033[36m",   # cyan
    EventType.RENAMED_MODIFIED: "\033[35m",   # magenta
    EventType.ACCEPTED:         "\033[34m",   # blue
    EventType.UNREADABLE:       "\033[90m",   # dark grey
}
_RESET = "\033[0m"

## formatting

## this describes what change happened

def format_change(change: Change, *, colour: bool = True) -> str:

    label = _LABELS.get(change.event_type, change.event_type.value.upper())
    icon  = _ICONS.get(change.event_type, "?")

    if change.event_type in (EventType.RENAMED, EventType.RENAMED_MODIFIED):
        path_part = f"{change.old_path}  →  {change.new_path}"
        if change.confidence is not None:
            path_part += f"  [tier {change.confidence}]"
    elif change.event_type == EventType.DELETED:
        path_part = change.old_path or ""
    else:
        path_part = change.new_path or change.old_path or ""

    line = f"  {icon}  [{label:<16}]  {path_part}"

    if colour:
        col = _ANSI.get(change.event_type, "")
        line = f"{col}{line}{_RESET}"

    return line


## runs the above format_change and give side effect of printing the summary. one like for each change

def print_summary(changes: list[Change], *, colour: bool = True) -> None:

    if not changes:
        print("No changes detected.")
        return

    for change in changes:
        print(format_change(change, colour=colour))

    print()
    counts: dict[EventType, int] = {}
    for c in changes:
        counts[c.event_type] = counts.get(c.event_type, 0) + 1

    parts = [f"{n} {et.value}" for et, n in sorted(counts.items(), key=lambda x: x[0].value)]
    total = sum(counts.values())
    print(f"  {total} change(s) — {', '.join(parts)}")
