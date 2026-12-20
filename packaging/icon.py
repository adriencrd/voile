"""Dessine l'icône de Voile (dégradé violet, « V » blanc) en 1024 px."""
import sys
from PIL import Image, ImageDraw, ImageFilter

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
grad = Image.new("RGBA", (S, S))
top, bot = (0x7B, 0x6A, 0xF0), (0x3B, 0x2A, 0xA8)
for y in range(S):
    t = y / (S - 1)
    c = tuple(int(top[i] + (bot[i] - top[i]) * t) for i in range(3)) + (255,)
    ImageDraw.Draw(grad).line([(0, y), (S, y)], fill=c)
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle([100, 100, S - 100, S - 100], radius=190, fill=255)
img.paste(grad, (0, 0), mask)
d = ImageDraw.Draw(img)
w = 70
d.line([(330, 340), (512, 700), (694, 340)], fill=(255, 255, 255, 255), width=w, joint="curve")
for p in [(330, 340), (694, 340), (512, 700)]:
    d.ellipse([p[0] - w // 2, p[1] - w // 2, p[0] + w // 2, p[1] + w // 2], fill=(255, 255, 255, 255))
img.save(sys.argv[1])
