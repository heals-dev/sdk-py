"""Text from the healer, made safe to log."""

#: The most characters of one peer string that go into a log line.
MAX_LOGGED = 200


def quoted(value: object) -> str:
    """value (its str) as a quoted, escaped literal of at most MAX_LOGGED
    characters (and "..." when cut): a line break or other control
    character can't start a forged log line, and a long string can't flood
    the log."""
    text = value if isinstance(value, str) else str(value)
    out = repr(text[:MAX_LOGGED])
    if len(text) > MAX_LOGGED or len(out) > MAX_LOGGED:
        out = out[:MAX_LOGGED] + "..."
    return out
