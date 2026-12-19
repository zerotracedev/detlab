#!/usr/bin/env python3
"""Render docs/demo.gif from real detlab output.

Usage: python scripts/render_demo.py /path/to/sigma/rules/linux

Every line in the image comes from running the commands below against the
fixtures in this repository; nothing is typed by hand. Needs Pillow
(pip install pillow); detlab itself does not.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "demo.gif"

W, LINE, PAD, FONT = 1120, 19, 18, 13
SCENE_SECONDS = 7

COLORS = {"bg": "#0d1117", "bar": "#161b22", "fg": "#c9d1d9", "dim": "#8b949e", "prompt": "#7ee787",
          "cmd": "#ffffff", "ok": "#3fb950", "miss": "#f85149", "fp": "#d29922", "hit": "#58a6ff"}


def run(args):
    res = subprocess.run([sys.executable, "-m", "detlab", *args], cwd=ROOT, capture_output=True, text=True)
    return (res.stdout + res.stderr).rstrip("\n").splitlines()


def color(line):
    s = line.strip()
    if s.startswith("- missed") or " MISSED " in line or "missed  :" in line:
        return COLORS["miss"]
    if s.startswith("! FP") or "FP      :" in line:
        return COLORS["fp"]
    if s.startswith("+ ["):
        return COLORS["hit"]
    if " covered " in line or "cases detected" in line or "matched (want 0)" in line:
        return COLORS["ok"]
    if s.startswith("[detlab]"):
        return COLORS["dim"]
    return COLORS["fg"]


def scenes(rules):
    return [
        ("detlab list --tag persistence", [l for l in run(["list", "--tag", "persistence"]) if "scenarios from" not in l]),
        ("detlab coverage sigma/rules/linux --scenario sudoers-modification --scenario sysctl-tampering",
         run(["coverage", rules, "--scenario", "sudoers-modification", "--scenario", "sysctl-tampering"])),
        ("detlab rule sudoers-modification   # replay the scenario's rule against every case",
         [l for l in run(["rule", "sudoers-modification", "-o", "/dev/null"]) if l.startswith("[detlab]")
          and "written" not in l]),
    ]


FONT_PATHS = ["/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/Library/Fonts/Menlo.ttc",
              "C:/Windows/Fonts/consola.ttf"]


def render(rules):
    from PIL import Image, ImageDraw, ImageFont  # only needed to build the demo

    font_path = next((f for f in FONT_PATHS if Path(f).exists()), None)
    font = ImageFont.truetype(font_path, FONT) if font_path else ImageFont.load_default()
    sc = scenes(rules)
    rows = max(len(lines) for _, lines in sc) + 2
    h = 34 + PAD * 2 + rows * LINE

    def frame(cmd, lines):
        im = Image.new("RGB", (W, h), COLORS["bg"])
        d = ImageDraw.Draw(im)
        d.rectangle([0, 0, W, 30], fill=COLORS["bar"])
        for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
            d.ellipse([12 + i * 18, 9, 23 + i * 18, 20], fill=c)
        d.text((W / 2, 15), "detlab", fill=COLORS["dim"], font=font, anchor="mm")
        y = 30 + PAD
        d.text((PAD, y), "$ ", fill=COLORS["prompt"], font=font)
        d.text((PAD + d.textlength("$ ", font=font), y), cmd, fill=COLORS["cmd"], font=font)
        for line in lines:
            y += LINE
            d.text((PAD, y), line[:136], fill=color(line), font=font)
        return im.convert("P", palette=Image.ADAPTIVE, colors=64)

    frames, durations = [], []
    for cmd, lines in sc:
        step = max(1, len(cmd) // 12)
        for n in range(step, len(cmd) + step, step):      # typing
            frames.append(frame(cmd[:n], []))
            durations.append(45)
        frames.append(frame(cmd, []))
        durations.append(400)
        frames.append(frame(cmd, lines))                    # output
        durations.append(SCENE_SECONDS * 1000)
    frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print(f"wrote {OUT.relative_to(ROOT)} ({len(sc)} scenes, {len(frames)} frames, {OUT.stat().st_size // 1024} KiB)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    render(sys.argv[1])
