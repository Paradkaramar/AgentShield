"""scripts/generate_icons.py
Generate high-resolution AgentShield v1.0.0 application and tray icons.
Outputs:
  - desktop/assets/icon.png (256x256 RGBA)
  - desktop/assets/icon.ico (16, 32, 48, 64, 128, 256)
  - desktop/tray_icon.png (32x32 RGBA)
"""
from pathlib import Path
from PIL import Image, ImageDraw


def draw_shield_icon(size: int = 256) -> Image.Image:
    # Render at 4x supersampling for crisp anti-aliased edges
    scale = 4
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    cx = s // 2
    # Outer shield polygon
    outer_pts = [
        (cx, int(s * 0.06)),
        (int(s * 0.88), int(s * 0.20)),
        (int(s * 0.82), int(s * 0.62)),
        (cx, int(s * 0.94)),
        (int(s * 0.18), int(s * 0.62)),
        (int(s * 0.12), int(s * 0.20)),
    ]
    draw.polygon(outer_pts, fill=(16, 185, 129, 255))  # Emerald accent #10b981

    # Inner dark navy shield
    inner_pts = [
        (cx, int(s * 0.12)),
        (int(s * 0.82), int(s * 0.24)),
        (int(s * 0.77), int(s * 0.60)),
        (cx, int(s * 0.88)),
        (int(s * 0.23), int(s * 0.60)),
        (int(s * 0.18), int(s * 0.24)),
    ]
    draw.polygon(inner_pts, fill=(10, 15, 29, 255))  # #0a0f1d

    # Cyan inner border highlight
    draw.line(inner_pts + [inner_pts[0]], fill=(6, 182, 212, 230), width=max(4, s // 48))

    # Central AI Nexus / Lock Core
    core_r = int(s * 0.14)
    core_cy = int(s * 0.48)
    draw.ellipse(
        [cx - core_r, core_cy - core_r, cx + core_r, core_cy + core_r],
        fill=(16, 185, 129, 45),
        outline=(16, 185, 129, 255),
        width=max(4, s // 42),
    )

    # Inner bright node
    dot_r = int(s * 0.055)
    draw.ellipse(
        [cx - dot_r, core_cy - dot_r, cx + dot_r, core_cy + dot_r],
        fill=(52, 211, 153, 255),
    )

    # Top-to-center security circuit lines
    lw = max(3, s // 54)
    draw.line([(cx, int(s * 0.22)), (cx, core_cy - core_r)], fill=(6, 182, 212, 220), width=lw)
    draw.line([(int(s * 0.32), int(s * 0.36)), (cx - core_r, core_cy)], fill=(6, 182, 212, 180), width=lw)
    draw.line([(int(s * 0.68), int(s * 0.36)), (cx + core_r, core_cy)], fill=(6, 182, 212, 180), width=lw)
    draw.line([(cx, core_cy + core_r), (cx, int(s * 0.74))], fill=(16, 185, 129, 220), width=lw)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    assets_dir = root / "desktop" / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    icon_256 = draw_shield_icon(256)
    png_path = assets_dir / "icon.png"
    ico_path = assets_dir / "icon.ico"
    tray_path = root / "desktop" / "tray_icon.png"

    icon_256.save(png_path, format="PNG")
    icon_256.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    tray_img = draw_shield_icon(32)
    tray_img.save(tray_path, format="PNG")

    print(f"Generated: {png_path} ({png_path.stat().st_size} bytes)")
    print(f"Generated: {ico_path} ({ico_path.stat().st_size} bytes)")
    print(f"Generated: {tray_path} ({tray_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
