"""Text that goes out to the healer: valid UTF-8, no NUL, bounded."""

from __future__ import annotations


def clean(value: str, limit: int) -> str:
    """value as valid UTF-8 text, cut to limit characters. Lone surrogates
    and NUL become U+FFFD: protobuf strings must be valid UTF-8, and the
    healer's store takes no NUL. Cut first, so a long value costs no more
    than limit: each character becomes one or more on its own."""
    text = value[:limit].encode("utf-8", "surrogatepass").decode("utf-8", "replace")
    return text.replace("\x00", "�")[:limit]


def describe(err: BaseException, limit: int = 200) -> str:
    """An exception as "Type: text", clean and cut to limit. An exception
    whose text can't be rendered (its __str__ raises) is just its type name."""
    name = type(err).__name__
    try:
        text = f"{name}: {err}"
    except Exception:  # noqa: BLE001 - any failure to render leaves the type name
        text = name
    return clean(text, limit)
