#!/usr/bin/env python3
"""Regenerá gekko-logo.ans con python3 toolbox/make-logo-ans.py [ancho]."""
import sys
from pathlib import Path
from PIL import Image

HERE = Path(__file__).resolve().parent
LIGHT, INK = (232, 255, 143), (193, 248, 46)
RESET = "\033[0m"


def lettering(width, height):
    """Usa sólo las letras GEKKO de la marca original, sin el subtítulo."""
    with Image.open(HERE.parent / "docs/brand/gekko-logo-white.png") as brand:
        letters = brand.crop((780, 244, 2028, 439)).getchannel("A")
    h = min(height, round(width * letters.height / letters.width))
    mask = Image.new("L", (width, height))
    mask.paste(letters.resize((width, h), Image.Resampling.LANCZOS),
               (0, (height - h) // 2))
    return mask


def braille(alpha, x, y):
    dots = 0
    weight = 0
    for i, column in enumerate(((1, 2, 4, 64), (8, 16, 32, 128))):
        for j, bit in enumerate(column):
            value = alpha.getpixel((x+i, y+j))
            if value >= 105:
                dots |= bit
                weight += value
    if not dots:
        return " "
    color = LIGHT if weight < 440 else INK if weight < 1500 else (151, 207, 47)
    rgb = ";".join(map(str, color))
    return f"\033[38;2;{rgb}m{chr(0x2800 + dots)}{RESET}"


def render(width):
    height = max(4, round(width * 12 / 78))
    icon = round(width * 24 / 78)
    gap = max(1, round(width * 4 / 78))
    letters = width - icon - gap
    alpha = Image.open(HERE / "gekko-logo.png").getchannel("A")
    alpha = alpha.resize((icon*2, height*4), Image.Resampling.LANCZOS)
    mask = lettering(letters * 2, height * 4)
    for row in range(height):
        left = "".join(braille(alpha, 2*x, 4*row) for x in range(icon))
        right = "".join(braille(mask, 2*x, 4*row) for x in range(letters))
        yield (left + " " * gap + right).rstrip()


if __name__ == "__main__":
    width = int(sys.argv[1]) if len(sys.argv) > 1 else 78
    if width < 8:
        sys.exit("Ancho mínimo de 8 columnas")
    (HERE / "gekko-logo.ans").write_text("\n".join(render(width)) + "\n", encoding="utf-8")
