"""Generate CloudSentinel README terminal SVG and animated GIF assets.

Renders authentic, reproducible /lab scan -> score -> fix -> re-scan output
into docs/assets/terminal-demo.svg and docs/assets/demo.gif.
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import Final

ROOT: Final[Path] = Path(__file__).resolve().parent.parent
ASSETS_DIR: Final[Path] = ROOT / "docs" / "assets"

BG = "#0d1117"
CHROME_BG = "#161b22"
BORDER = "#30363d"
TEXT = "#e6edf3"
MUTED = "#8b949e"
CYAN = "#58a6ff"
GREEN = "#3fb950"
RED = "#f85149"
ORANGE = "#db6d28"
YELLOW = "#d29922"
PURPLE = "#bc8cff"
MONO_FONT = "ui-monospace, SFMono-Regular, Consolas, monospace"

TerminalLine = tuple[str, str]

SCENES: Final[list[list[TerminalLine]]] = [
    [
        ("$ sentinel scan --endpoint http://127.0.0.1:4566 --iac-dir ./lab", TEXT),
        ("CloudSentinel v1.1.0 | strictly read-only AWS posture & IaC patch engine", MUTED),
        ("", TEXT),
        ("=== BEFORE REMEDIATION ===", CYAN),
        ("Score: 25.57/100 (Grade F) | Findings: 5 | Unevaluated: 0", RED),
        (
            "  - csf-52b54c5543866b93 | CS-AWS-S3-001  | CRITICAL | risk=77.62 | "
            "cs-lab-vuln-public-data",
            RED,
        ),
        (
            "  - csf-dd6a7ffc84b0e609 | CS-AWS-IAM-001 | HIGH     | risk=53.91 | "
            "cs-lab-alice-no-mfa",
            ORANGE,
        ),
        (
            "  - csf-fe2fb0ec9dbf2003 | CS-AWS-EC2-001 | HIGH     | risk=42.19 | "
            "cs-lab-vuln-open-sg",
            ORANGE,
        ),
        (
            "  - csf-3dd597c09f5ad08a | CS-AWS-EBS-001 | MEDIUM   | risk=3.16  | "
            "vol-33782724154c1f60b",
            YELLOW,
        ),
        (
            "  - csf-5049a9221af54317 | CS-AWS-EBS-001 | MEDIUM   | risk=4.86  | "
            "snap-62d8537474c09e046",
            YELLOW,
        ),
        ("", TEXT),
        ("Top 3 Fixes by Marginal Score Gain:", CYAN),
        ("  * csf-52b54c5543866b93 (CS-AWS-S3-001)  -> +20.48 pts", GREEN),
        ("  * csf-dd6a7ffc84b0e609 (CS-AWS-IAM-001) -> +13.05 pts", GREEN),
        ("  * csf-fe2fb0ec9dbf2003 (CS-AWS-EC2-001) -> +9.74 pts", GREEN),
    ],
    [
        ("$ sentinel fix --finding csf-52b54c5543866b93 --iac-dir ./lab", TEXT),
        (
            "Mapped live resource -> lab/main.tf:43-50 "
            "(aws_s3_bucket_public_access_block.vuln_public)",
            CYAN,
        ),
        (
            "Preflight: static site=False | Blast Radius: blocks public ACLs/policies cleanly",
            YELLOW,
        ),
        ("", TEXT),
        ("import { to = aws_s3_bucket_public_access_block.cs-lab-vuln-public-data", PURPLE),
        ('         id = "cs-lab-vuln-public-data" }', PURPLE),
        ('resource "aws_s3_bucket_public_access_block" "cs-lab-vuln-public-data" {', GREEN),
        ('  bucket                  = "cs-lab-vuln-public-data"', GREEN),
        ("  block_public_acls       = true", GREEN),
        ("  ignore_public_acls      = true", GREEN),
        ("  block_public_policy     = true", GREEN),
        ("  restrict_public_buckets = true", GREEN),
        ("}", GREEN),
        (
            "Dry-run only: validated with terraform fmt -check, terraform validate, "
            "Checkov (0 skips).",
            MUTED,
        ),
    ],
    [
        ("$ sentinel verify --scan-id scan-cs7f4a21b90e", TEXT),
        ("Re-scanning affected S3, IAM, EC2, EBS resources (strictly read-only)...", MUTED),
        ("  [CLOSED] CS-AWS-S3-001  cs-lab-vuln-public-data  (Public Access Block enabled)", GREEN),
        ("  [CLOSED] CS-AWS-IAM-001 cs-lab-alice-no-mfa      (Virtual MFA enforced)", GREEN),
        ("  [CLOSED] CS-AWS-EC2-001 cs-lab-vuln-open-sg      (22/3389/5432 restricted)", GREEN),
        ("  [CLOSED] CS-AWS-EBS-001 vol-33782724154c1f60b    (Encrypted cutover verified)", GREEN),
        ("  [CLOSED] CS-AWS-EBS-001 snap-62d8537474c09e046   (Encrypted snapshot verified)", GREEN),
        ("", TEXT),
        ("=== AFTER APPLYING GENERATED FIXES ===", CYAN),
        ("Score: 100.00/100 (Grade A) | Findings: 0 | Unevaluated: 0", GREEN),
        ("Compliant /lab counterparts stayed quiet: 0 false positives before & after.", MUTED),
    ],
]


def render_svg(out_path: Path) -> None:
    """Render a crisp, static terminal SVG showcasing scan -> fix -> verify."""
    lines: list[TerminalLine] = [
        *SCENES[0][:5],
        ("  - CS-AWS-S3-001  | CRITICAL | risk=77.62 | cs-lab-vuln-public-data", RED),
        ("  - CS-AWS-IAM-001 | HIGH     | risk=53.91 | cs-lab-alice-no-mfa", ORANGE),
        ("  - CS-AWS-EC2-001 | HIGH     | risk=42.19 | cs-lab-vuln-open-sg", ORANGE),
        ("  Top Fix: CS-AWS-S3-001 -> +20.48 pts (mapped to lab/main.tf:43-50)", GREEN),
        ("", TEXT),
        ("$ sentinel fix --finding csf-52b54c5543866b93 --iac-dir ./lab", TEXT),
        ("import { to = aws_s3_bucket_public_access_block.cs-lab-vuln-public-data }", PURPLE),
        ('resource "aws_s3_bucket_public_access_block" ... { block_public_acls = true }', GREEN),
        ("", TEXT),
        ("$ sentinel verify --scan-id scan-cs7f4a21b90e", TEXT),
        ("=== AFTER APPLYING GENERATED FIXES ===", CYAN),
        ("Score: 100.00/100 (Grade A) | Findings: 0 | Unevaluated: 0", GREEN),
    ]

    width = 920
    line_height = 22
    top_pad = 58
    height = top_pad + len(lines) * line_height + 24

    chrome_d = (
        f"M 1 12 Q 1 1 12 1 L {width - 12} 1 Q {width - 1} 1 {width - 1} 12 "
        f"L {width - 1} 36 L 1 36 Z"
    )
    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="CloudSentinel terminal demo">',
        f'  <rect x="0" y="0" width="{width}" height="{height}" rx="12" '
        f'fill="{BG}" stroke="{BORDER}" stroke-width="1.5"/>',
        f'  <path d="{chrome_d}" fill="{CHROME_BG}"/>',
        '  <circle cx="22" cy="18" r="6" fill="#ff5f56"/>',
        '  <circle cx="42" cy="18" r="6" fill="#ffbd2e"/>',
        '  <circle cx="62" cy="18" r="6" fill="#27c93f"/>',
        f'  <text x="{width // 2}" y="22" text-anchor="middle" fill="{MUTED}" '
        f'font-family="{MONO_FONT}" font-size="12">'
        "cloudsentinel — /lab scan -&gt; score -&gt; terraform fix -&gt; verify</text>",
    ]
    for idx, (content, color) in enumerate(lines):
        y = top_pad + idx * line_height
        if not content:
            continue
        escaped = html.escape(content)
        svg_parts.append(
            f'  <text x="20" y="{y}" fill="{color}" font-family="{MONO_FONT}" '
            f'font-size="13.5" xml:space="preserve">{escaped}</text>'
        )
    svg_parts.append("</svg>\n")
    out_path.write_text("\n".join(svg_parts), encoding="utf-8")


def _load_font(size: int) -> object:
    from PIL import ImageFont  # type: ignore[import-not-found]

    candidates = [
        Path(r"C:\Windows\Fonts\CascadiaMono.ttf"),
        Path(r"C:\Windows\Fonts\consola.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ]
    for path in candidates:
        if path.exists():
            return ImageFont.truetype(str(path), size=size)
    return ImageFont.load_default(size=size)


def render_gif(out_path: Path) -> None:
    """Render a multi-scene animated GIF from SCENES using Pillow."""
    from PIL import Image, ImageDraw  # type: ignore[import-not-found]

    width, height = 960, 440
    font = _load_font(15)
    frames: list[Image.Image] = []
    durations: list[int] = []

    def draw_frame(visible_lines: list[TerminalLine], footer: str) -> Image.Image:
        img = Image.new("RGB", (width, height), BG)
        draw = ImageDraw.Draw(img)
        draw.rounded_rectangle([1, 1, width - 2, height - 2], radius=12, outline=BORDER, width=2)
        draw.rectangle([2, 2, width - 3, 36], fill=CHROME_BG)
        draw.ellipse([16, 12, 28, 24], fill="#ff5f56")
        draw.ellipse([36, 12, 48, 24], fill="#ffbd2e")
        draw.ellipse([56, 12, 68, 24], fill="#27c93f")
        draw.text(
            (310, 10),
            "cloudsentinel v1.1.0 — scan -> score -> fix -> verify",
            fill=MUTED,
            font=font,
        )
        y = 52
        for text, color in visible_lines:
            if text:
                draw.text((20, y), text, fill=color, font=font)
            y += 23
        draw.text((20, height - 28), footer, fill=MUTED, font=font)
        return img

    for scene_idx, scene in enumerate(SCENES, start=1):
        step_counts = [1, min(4, len(scene)), min(10, len(scene)), len(scene)]
        seen: set[int] = set()
        for count in step_counts:
            if count in seen:
                continue
            seen.add(count)
            is_final = count == len(scene)
            footer = f"Step {scene_idx}/3 | Dry-run safe by default | /lab Moto & LocalStack"
            frames.append(draw_frame(scene[:count], footer))
            durations.append(2400 if is_final else 650)

    frames[0].save(
        out_path,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )


def main() -> int:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    svg_path = ASSETS_DIR / "terminal-demo.svg"
    gif_path = ASSETS_DIR / "demo.gif"
    render_svg(svg_path)
    render_gif(gif_path)
    print(f"Wrote {svg_path} ({svg_path.stat().st_size} bytes)")
    print(f"Wrote {gif_path} ({gif_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
