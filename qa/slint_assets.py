"""Воспроизводим иконки и шрифты из исходной панели R2O. Нужны fonttools[woff] и brotli, Pillow с WebP."""
import re
import sys
import tempfile
from pathlib import Path
from fontTools.ttLib import TTFont
from fontTools.merge import Merger
from fontTools.varLib.instancer import instantiateVariableFont

src = Path(sys.argv[1]) / "crates/r2o-panel/assets"
out = Path(__file__).resolve().parents[1] / "desktop/slint/assets"
out.mkdir(exist_ok=True, parents=True)
for path in [src / "favicon.svg", *(src / "fonts").glob("OFL*.txt")]:
    (out / path.name).write_bytes(path.read_bytes())
# Встроенный PNG из более ранней панели совпадает с текущим WebP без потерь.
# Не перезаписываем его при несовпадении изображений.
from PIL import Image
with Image.open(src / "meta-marks.webp") as webp, Image.open(out / "meta-marks.png") as png:
    assert webp.size == png.size and webp.convert("RGBA").tobytes() == png.convert("RGBA").tobytes()
html = (src / "index.html").read_text(encoding="utf-8")
for name, data in re.findall(r'<symbol id="i-([^"]+)" viewBox="0 0 24 24">(.*?)</symbol>', html, re.S):
    if name in {"warp","meta-dns","telegram-watchdog","firewall-watchdog","log-maintenance","dns"}:
        continue
    (out / (name + ".svg")).write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">'
        + data + "</svg>\n", encoding="utf-8", newline="\n")

for base, weight, family in [("manrope", 500, "R2W Sans"), ("manrope", 700, "R2W Sans"),
                            ("manrope", 800, "R2W Sans"), ("unbounded", 600, "R2W Display"),
                            ("plexmono", 400, "R2W Mono"), ("plexmono-semibold", 600, "R2W Mono")]:
    with tempfile.TemporaryDirectory() as work:
        paths = []
        for lang in ["latin", "cyrillic"]:
            font = TTFont(src / f"fonts/{base}-{lang}.woff2", recalcTimestamp=False)
            font.flavor = None
            if 'fvar' in font:
                instantiateVariableFont(font, {"wght": weight}, inplace=True)
            paths.append(str(Path(work) / f"{lang}.ttf"))
            font.save(paths[-1])
        font = Merger().merge(paths)
        font.recalcTimestamp = False
        font["head"].modified = font["head"].created
        style = {400:"Regular",500:"Medium",600:"SemiBold",700:"Bold",800:"ExtraBold"}[weight]
        for i, label in [(1,family),(2,style),(3,family+" "+style),(4,family+" "+style),
                         (6,family.replace(" ","")+"-"+style),(16,family),(17,style)]:
            font["name"].removeNames(nameID=i)
            font["name"].setName(label, i, 3, 1, 0x409)
        font["OS/2"].usWeightClass = weight
        assert all(ord(c) in font.getBestCmap() for c in "Обзор r2w")
        font.save(out / f"{base}-{weight}.ttf")
