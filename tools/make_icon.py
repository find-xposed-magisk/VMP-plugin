"""Draw KozCRC's classic document icon on native 16px and 32px grids."""
from io import BytesIO
from pathlib import Path
import struct
from PIL import Image, ImageDraw, ImageFont

ASSETS = Path(__file__).resolve().parents[1] / "assets"
ASSETS.mkdir(exist_ok=True)
SMALL = {"C": ("111", "100", "100", "100", "111"), "R": ("110", "101", "110", "101", "101")}
LARGE = {
    "C": ("01111", "11000", "11000", "11000", "11000", "11000", "01111"),
    "R": ("11110", "11011", "11011", "11110", "11100", "11010", "11011"),
}

def artwork(grid):
    if grid == 16:
        rects = [
            (3, 2, 12, 13, "#808080"),
            (1, 0, 10, 1, "#000000"), (1, 0, 1, 15, "#000000"),
            (1, 14, 13, 1, "#000000"), (13, 4, 1, 11, "#000000"),
            (2, 1, 8, 13, "#FFFFFF"), (10, 5, 3, 9, "#FFFFFF"),
            (10, 1, 1, 4, "#000000"), (11, 1, 1, 1, "#000000"),
            (12, 2, 1, 1, "#000000"), (13, 3, 1, 1, "#000000"),
            (11, 2, 1, 2, "#C0C0C0"), (12, 3, 1, 1, "#C0C0C0"),
            (10, 4, 3, 1, "#000000"), (3, 3, 5, 1, "#000080"),
            (3, 12, 3, 1, "#808080"), (7, 12, 4, 1, "#808080"),
        ]
        x, y, font = 2, 6, SMALL
    else:
        rects = [
            (7, 4, 22, 27, "#808080"),
            (4, 1, 17, 1, "#000000"), (4, 1, 1, 28, "#000000"),
            (4, 28, 23, 1, "#000000"), (26, 7, 1, 22, "#000000"),
            (5, 2, 15, 26, "#FFFFFF"), (20, 8, 6, 20, "#FFFFFF"),
            (20, 2, 1, 6, "#000000"), (21, 2, 1, 1, "#000000"),
            (22, 3, 1, 1, "#000000"), (23, 4, 1, 1, "#000000"),
            (24, 5, 1, 1, "#000000"), (25, 6, 1, 1, "#000000"),
            (21, 3, 1, 4, "#C0C0C0"), (22, 4, 1, 3, "#C0C0C0"),
            (23, 5, 1, 2, "#C0C0C0"), (24, 6, 1, 1, "#C0C0C0"),
            (20, 7, 6, 1, "#000000"),
            (7, 5, 9, 1, "#000080"), (7, 7, 6, 1, "#808080"),
            (7, 21, 5, 1, "#808080"), (14, 21, 9, 1, "#808080"),
            (7, 24, 3, 1, "#000080"), (12, 24, 4, 1, "#000080"), (18, 24, 5, 1, "#000080"),
        ]
        x, y, font = 7, 11, LARGE
    for letter in "CRC":
        for row, line in enumerate(font[letter]):
            for column, pixel in enumerate(line):
                if pixel == "1": rects.append((x + column, y + row, 1, 1, "#B00000"))
        x += len(font[letter][0]) + 1
    return rects

def render(size):
    grid = 16 if size <= 24 else 32
    image = Image.new("RGBA", (grid, grid))
    draw = ImageDraw.Draw(image)
    for x, y, w, h, color in artwork(grid):
        draw.rectangle((x, y, x + w - 1, y + h - 1), fill=color)
    return image if size == grid else image.resize((size, size), Image.Resampling.NEAREST)

def svg(grid, filename):
    shapes = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{color}"/>'
              for x, y, w, h, color in artwork(grid)]
    (ASSETS / filename).write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {grid} {grid}" shape-rendering="crispEdges">\n'
        + "\n".join(shapes) + "\n</svg>\n", encoding="utf-8")

sizes = (16, 20, 24, 32, 48, 64, 128, 256)
frames = {size: render(size) for size in sizes}
for size, name in ((16, "kozcrc-menu.png"), (32, "kozcrc-32.png"), (256, "kozcrc.png")):
    frames[size].save(ASSETS / name)
svg(16, "kozcrc-menu.svg")
svg(32, "kozcrc.svg")
payloads = []
for size in sizes:
    buffer = BytesIO()
    frames[size].save(buffer, format="PNG")
    payloads.append(buffer.getvalue())
offset = 6 + 16 * len(sizes)
directory = bytearray(struct.pack("<HHH", 0, 1, len(sizes)))
for size, data in zip(sizes, payloads):
    directory += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
    offset += len(data)
(ASSETS / "kozcrc.ico").write_bytes(bytes(directory) + b"".join(payloads))
preview = Image.new("RGB", (520, 220), "#C0C0C0")
draw = ImageDraw.Draw(preview)
font = ImageFont.truetype("C:/Windows/Fonts/tahoma.ttf", 13)
draw.rectangle((0, 0, 519, 23), fill="#000080")
draw.text((8, 4), "KozCRC", font=font, fill="white")
preview.paste(frames[128], (28, 51), frames[128])
for x, size in ((220, 16), (290, 32), (390, 48)):
    preview.paste(frames[size], (x, 111 - size // 2), frames[size])
    draw.text((x, 155), f"{size} x {size}", font=font, fill="black")
draw.text((28, 190), "32 x 32  (4x)", font=font, fill="black")
preview.save(ASSETS / "kozcrc-preview.png")
print("Generated classic CRC icon: SVG, PNG and 8-size ICO.")
