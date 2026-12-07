"""Jinja filters and display helpers."""
from __future__ import annotations

import datetime as dt


def compact_num(value: float | int | None) -> str:
    if value is None:
        return ""
    value = float(value)
    sign = "-" if value < 0 else ""
    absolute = abs(value)
    for unit, divisor in (("B", 1e9), ("M", 1e6), ("k", 1e3)):
        if absolute >= divisor:
            number = f"{absolute / divisor:.1f}".rstrip("0").rstrip(".")
            return f"{sign}{number}{unit}"
    if absolute >= 10:
        return f"{sign}{absolute:.0f}"
    return f"{sign}{absolute:.2f}".rstrip("0").rstrip(".")


def fmt_bytes(value: float | int | None) -> str:
    if value is None:
        return ""
    value = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1000 or unit == "TB":
            return f"{int(value):,} B" if unit == "B" else f"{value:,.1f} {unit}"
        value /= 1000
    return ""


def pct(value: float | int | None) -> str:
    if value is None:
        return ""
    return f"{float(value):.1%}"


def risk_class(value: float | int | None) -> str:
    value = float(value or 0)
    if value >= 40:
        return "r-crit"
    if value >= 30:
        return "r-hi"
    if value >= 18:
        return "r-md"
    return "r-lo"


def when_ts(value: int | float | None, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    if value in (None, ""):
        return ""
    return dt.datetime.fromtimestamp(int(value)).strftime(fmt)


def register_filters(app) -> None:
    app.jinja_env.filters["compact_num"] = compact_num
    app.jinja_env.filters["fmt_bytes"] = fmt_bytes
    app.jinja_env.filters["pct"] = pct
    app.jinja_env.filters["risk_class"] = risk_class
    app.jinja_env.filters["when_ts"] = when_ts
