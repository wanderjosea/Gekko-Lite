"""Shared checks for the headings and labels of a rendered map."""
from __future__ import annotations

import re


def map_headings(figure: str) -> tuple[list[str], list[str]]:
    """The column headings and the group headings (spec 050) of a drawing of layered_svg, in document order."""
    return (re.findall(r'y="18" font-size="13" font-weight="700" fill="currentColor">([^<]*)<', figure),
            re.findall(r'font-size="12" font-weight="700" fill="currentColor">([^<]*)<', figure))


def map_columns(figure: str) -> dict[str, list[tuple[str, str]]]:
    """{column heading: [(heading of its group or "", label of the box)]} of a drawing of layered_svg, in document order."""
    columns, column, group = {}, "", ""
    for size, bold, text in re.findall(r'<text x="\d+" y="\d+" font-size="(1[23])"( font-weight="700")? fill="currentColor">([^<]*)</text>', figure):
        if size == "13":
            column, group = text, ""
            columns[column] = []
        elif bold:
            group = text
        else:
            columns[column].append((group, text))
    return columns


def map_labels(figure: str) -> list[str]:
    """The labels of the boxes of a drawing of layered_svg, in document order."""
    return re.findall(r'<text x="\d+" y="\d+" font-size="12" fill="currentColor">([^<]*)</text>', figure)
