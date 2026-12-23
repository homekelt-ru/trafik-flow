"""Серверная генерация лёгких SVG-графиков для встроенной веб-панели.

Графики строятся без внешних JS-библиотек и CDN: это позволяет сохранить
строгую CSP (`default-src 'self'`) и работать без доступа в интернет.
"""

from __future__ import annotations

import html
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from math import ceil, floor, log10

from markupsafe import Markup

CHART_COLORS = (
    "#1f5fa8",
    "#0e7c5b",
    "#b4740e",
    "#c4442f",
    "#6b4fa0",
    "#2a8fa3",
    "#8a5a2b",
    "#84949d",
)

_BYTE_UNITS = ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ")
_BIT_UNITS = ("бит/с", "Кбит/с", "Мбит/с", "Гбит/с", "Тбит/с")


def format_bytes(value: float | int | None, decimals: int = 1) -> str:
    if value is None:
        return "—"
    number = float(value)
    if number == 0:
        return "0 Б"
    sign = "-" if number < 0 else ""
    number = abs(number)
    index = 0
    while number >= 1024 and index < len(_BYTE_UNITS) - 1:
        number /= 1024
        index += 1
    if index == 0:
        return f"{sign}{int(round(number))} {_BYTE_UNITS[index]}"
    return f"{sign}{number:.{decimals}f} {_BYTE_UNITS[index]}"


def format_bits(value: float | int | None, decimals: int = 1) -> str:
    if value is None:
        return "—"
    number = float(value)
    if number == 0:
        return "0 бит/с"
    sign = "-" if number < 0 else ""
    number = abs(number)
    index = 0
    while number >= 1000 and index < len(_BIT_UNITS) - 1:
        number /= 1000
        index += 1
    if index == 0:
        return f"{sign}{int(round(number))} {_BIT_UNITS[index]}"
    return f"{sign}{number:.{decimals}f} {_BIT_UNITS[index]}"


def format_number(value: float | int | None) -> str:
    if value is None:
        return "—"
    return f"{int(round(value)):,}".replace(",", "\u00a0")


def format_percent(value: float | int | None) -> str:
    if value is None:
        return "—"
    return f"{float(value):.1f}%"


def shorten(value: str, limit: int = 26) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


@dataclass(frozen=True)
class ChartSeries:
    name: str
    points: Sequence[tuple[datetime, float | None]]
    color: str = CHART_COLORS[0]


def _nice_ceil(value: float) -> float:
    if value <= 0:
        return 1.0
    exponent = floor(log10(value))
    fraction = value / (10**exponent)
    for candidate in (1.0, 2.0, 2.5, 5.0, 10.0):
        if fraction <= candidate:
            return candidate * (10**exponent)
    return 10.0 * (10**exponent)


def _format_axis_time(value: datetime, span_seconds: float) -> str:
    moment = value.astimezone(timezone.utc)
    if span_seconds <= 36 * 3600:
        return moment.strftime("%H:%M")
    if span_seconds <= 7 * 86400:
        return moment.strftime("%d.%m %H:%M")
    return moment.strftime("%d.%m")


def line_chart(
    series: Sequence[ChartSeries],
    *,
    width: int = 920,
    height: int = 280,
    value_formatter: Callable[[float | None], str] = format_bits,
    empty_text: str = "Нет данных за выбранный период",
) -> Markup:
    points_with_times: list[tuple[datetime, float]] = []
    all_times: list[datetime] = []
    for line in series:
        for moment, value in line.points:
            all_times.append(moment)
            if value is not None:
                points_with_times.append((moment, max(float(value), 0.0)))
    if not all_times or not points_with_times:
        return Markup('<p class="chart-empty">{}</p>').format(empty_text)

    min_time = min(all_times)
    max_time = max(all_times)
    span_seconds = max((max_time - min_time).total_seconds(), 1.0)
    max_value = _nice_ceil(max(value for _, value in points_with_times))
    multi = len(series) > 1
    left = 78
    right = 18
    top = 34 if multi else 16
    bottom = 32
    plot_width = width - left - right
    plot_height = height - top - bottom
    if plot_width <= 10 or plot_height <= 10:
        return Markup('<p class="chart-empty">{}</p>').format(empty_text)

    def x_coord(moment: datetime) -> float:
        ratio = (moment - min_time).total_seconds() / span_seconds
        return left + min(max(ratio, 0.0), 1.0) * plot_width

    def y_coord(value: float) -> float:
        ratio = min(max(value / max_value, 0.0), 1.0)
        return top + plot_height - ratio * plot_height

    parts: list[str] = [
        f'<svg class="chart-svg" viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="График трафика" xmlns="http://www.w3.org/2000/svg">'
    ]

    # Горизонтальная сетка и подписи оси Y.
    for step in range(5):
        ratio = step / 4
        y = top + plot_height - ratio * plot_height
        value = max_value * ratio
        parts.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_width}" y2="{y:.1f}" '
            f'stroke="#d4dde0" stroke-width="1" />'
        )
        label = html.escape(value_formatter(value))
        parts.append(
            f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" '
            f'font-size="11" fill="#4a5d68">{label}</text>'
        )

    # Подписи оси X.
    for index in range(3):
        ratio = index / 2
        moment = min_time + (max_time - min_time) * ratio
        x = left + ratio * plot_width
        anchor = "start" if index == 0 else "end" if index == 2 else "middle"
        label = html.escape(_format_axis_time(moment, span_seconds))
        parts.append(
            f'<text x="{x:.1f}" y="{height - 10}" text-anchor="{anchor}" '
            f'font-size="11" fill="#4a5d68">{label}</text>'
        )
    parts.append(
        f'<text x="{width - right}" y="{height - 10}" text-anchor="end" '
        f'font-size="10" fill="#84949d">UTC</text>'
    )

    # Линии рядов; одиночные точки рисуем маркерами, чтобы они были видны.
    for line in series:
        segments: list[list[tuple[float, float]]] = []
        current_points: list[tuple[float, float]] = []
        for moment, value in line.points:
            if value is None:
                if current_points:
                    segments.append(current_points)
                    current_points = []
                continue
            current_points.append(
                (x_coord(moment), y_coord(max(float(value), 0.0)))
            )
        if current_points:
            segments.append(current_points)
        for segment in segments:
            if len(segment) == 1:
                x, y = segment[0]
                parts.append(
                    f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="{line.color}" />'
                )
                continue
            path_data = " ".join(
                f"{'M' if index == 0 else 'L'} {x:.1f} {y:.1f}"
                for index, (x, y) in enumerate(segment)
            )
            parts.append(
                f'<path d="{path_data}" fill="none" stroke="{line.color}" '
                f'stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />'
            )

    # Легенда для нескольких рядов.
    if multi:
        x = left
        for line in series:
            label = html.escape(line.name)
            parts.append(
                f'<rect x="{x}" y="9" width="10" height="10" rx="2" fill="{line.color}" />'
            )
            parts.append(
                f'<text x="{x + 15}" y="18" font-size="11.5" fill="#172834">{label}</text>'
            )
            x += 25 + len(line.name) * 7
            if x > width - 80:
                break

    parts.append("</svg>")
    return Markup("".join(parts))


def bar_chart(
    items: Sequence[tuple[str, float, str]],
    *,
    width: int = 560,
    row_height: int = 25,
    empty_text: str = "Нет данных",
    color: str = CHART_COLORS[0],
) -> Markup:
    if not items:
        return Markup('<p class="chart-empty">{}</p>').format(empty_text)
    max_value = max((float(value) for _, value, _ in items), default=0.0)
    if max_value <= 0:
        max_value = 1.0
    left = 170
    right = 78
    label_width = width - left - right
    height = max(row_height * len(items) + 4, row_height)
    parts: list[str] = [
        f'<svg class="chart-svg chart-svg--bars" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="Распределение" xmlns="http://www.w3.org/2000/svg">'
    ]
    for index, (raw_label, value, display) in enumerate(items):
        y = index * row_height + 4
        label = html.escape(shorten(raw_label, 24))
        parts.append(
            f'<text x="0" y="{y + 13}" font-size="11.5" fill="#172834">{label}</text>'
        )
        parts.append(
            f'<rect x="{left}" y="{y + 3}" width="{label_width}" height="13" rx="3" '
            f'fill="#e8eef0" />'
        )
        ratio = min(max(float(value) / max_value, 0.0), 1.0)
        bar_width = max(label_width * ratio, 1.0 if value > 0 else 0.0)
        if bar_width > 0:
            parts.append(
                f'<rect x="{left}" y="{y + 3}" width="{bar_width:.1f}" height="13" '
                f'rx="3" fill="{color}" />'
            )
        parts.append(
            f'<text x="{width}" y="{y + 13}" text-anchor="end" font-size="11" '
            f'fill="#4a5d68">{html.escape(display)}</text>'
        )
    parts.append("</svg>")
    return Markup("".join(parts))


def downsample(
    points: Sequence[tuple[datetime, float | None]],
    max_points: int = 600,
) -> list[tuple[datetime, float | None]]:
    """Прореживание длинного ряда для графика (усреднение по корзинам)."""
    if len(points) <= max_points:
        return list(points)
    bucket_size = ceil(len(points) / max_points)
    result: list[tuple[datetime, float | None]] = []
    for start in range(0, len(points), bucket_size):
        chunk = points[start : start + bucket_size]
        values = [value for _, value in chunk if value is not None]
        result.append((chunk[0][0], sum(values) / len(values) if values else None))
    return result
