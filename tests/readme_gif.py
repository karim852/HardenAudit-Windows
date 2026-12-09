"""Record an animated GIF of a HardenAudit report for the README.

Usage: python3 readme_gif.py <report.html> <out.gif> [chrome path]
Needs: pip install playwright pillow (uses the installed Google Chrome, no browser download).
Shows the motion layer: count-up, spotlight, sliding highlight, cascading rows, detail window.
"""
import asyncio, io, sys
from PIL import Image
from playwright.async_api import async_playwright

SRC, OUT = sys.argv[1], sys.argv[2]
CHROME = sys.argv[3] if len(sys.argv) > 3 else "/usr/bin/google-chrome"
W, H, SCALE = 1280, 760, 0.75
frames, durations = [], []

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        pg = await b.new_page(viewport={"width": W, "height": H})
        async def snap(wait, hold=90):
            await pg.wait_for_timeout(wait)
            img = Image.open(io.BytesIO(await pg.screenshot())).convert("RGB")
            frames.append(img.resize((int(W * SCALE), int(H * SCALE)), Image.LANCZOS)); durations.append(hold)
        async def view(name, n=6):
            await pg.click(f'#tabs button[data-view="{name}"]')
            for _ in range(n): await snap(70)
            await snap(600, 1400)
        await pg.goto("file://" + SRC)
        for _ in range(10): await snap(80)          # summary: numbers count up, gauges slide
        await snap(500, 1600)
        tile = pg.locator(".tile").first; bb = await tile.bounding_box()
        if bb:
            for k in range(5): await pg.mouse.move(bb["x"] + 30 + k * 45, bb["y"] + 25); await snap(60)
        await view("findings")
        await view("accounts", 5)
        await view("findings", 4)
        row = pg.locator("details.finding > summary").first
        if await row.count():
            await row.click()
            for _ in range(7): await snap(60)        # spring opening, ID decodes
            await snap(500, 1600)
            await pg.keyboard.press("Escape"); await snap(300)
        await pg.evaluate('document.documentElement.setAttribute("data-theme","dark")')
        await view("summary", 4)
        await b.close()
    pal = [f.quantize(colors=128, method=Image.Quantize.MEDIANCUT) for f in frames]
    pal[0].save(OUT, save_all=True, append_images=pal[1:], duration=durations, loop=0, optimize=True)
    print(f"{OUT}: {len(frames)} frames")

asyncio.run(main())
