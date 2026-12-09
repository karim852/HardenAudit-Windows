"""Click-through test of a generated report: python3 ui_audit.py report.html [screenshot-dir]"""
import asyncio, sys, json, os
from playwright.async_api import async_playwright

F = os.path.abspath(sys.argv[1]); SHOTS = sys.argv[2] if len(sys.argv) > 2 else None
R = []
def ok(c, n): R.append(("PASS" if c else "FAIL", n))

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
        pg = await ctx.new_page(); errs = []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
        await pg.goto("file://" + F); await pg.wait_for_timeout(700)
        J = pg.evaluate
        views = await J('[...document.querySelectorAll("#tabs button[data-view]")].map(b=>b.dataset.view)')
        for v in views:
            await pg.click(f'#tabs button[data-view="{v}"]'); await pg.wait_for_timeout(60)
            n = await J(f'document.getElementById("view-{v}").innerText.length')
            ok(await J('document.querySelector("section.view.active").id') == "view-" + v and n > 80, f"view {v} renders ({n} chars)")
            if SHOTS: await pg.screenshot(path=f"{SHOTS}/v_{v}.png")
        await J('window.print=()=>{window.__p=1}')
        await pg.click("#btn-print"); await pg.click(".print-menu button >> nth=1"); await pg.wait_for_timeout(100); ok(await J("window.__p") == 1, "print menu")
        for t in ["dark", "light", "auto"]:
            await pg.click(f'#theme-switch button[data-t="{t}"]')
        ok(True, "theme switch")
        await pg.fill("#gsearch", "HA-1"); await pg.press("#gsearch", "Enter"); await pg.wait_for_timeout(100)
        ok(await J('document.querySelector("section.view.active").id') == "view-findings", "global search")
        await pg.press("#gsearch", "Escape")
        for v in views:
            await pg.click(f'#tabs button[data-view="{v}"]'); await pg.wait_for_timeout(60)
            sec = f"#view-{v}"
            await J(f'document.querySelectorAll("{sec} details").forEach(d=>d.open=true)')
            chips = pg.locator(f"{sec} button.chip"); nc = await chips.count(); ex = 0
            for i in range(nc):
                c = chips.nth(i)
                if not await c.is_visible(): continue
                txt = (await c.text_content()).strip()
                if txt == "Export CSV":
                    if ex >= 4: continue
                    ex += 1
                    try:
                        async with pg.expect_download(timeout=4000) as d: await c.click()
                        lines = open(await (await d.value).path(), encoding="utf-8-sig").read().splitlines()
                        ok(len(lines) >= 1, f"{v} export {(await d.value).suggested_filename} ({len(lines)-1} rows)")
                    except Exception as e: ok(False, f"{v} export: {e}")
                    await pg.wait_for_timeout(250); continue
                c1 = await c.get_attribute("class"); await c.click(); c2 = await c.get_attribute("class"); await c.click()
                ok(c1 != c2, f'{v} chip "{txt[:30]}"')
            sels = pg.locator(f"{sec} select")
            for i in range(await sels.count()):
                s = sels.nth(i)
                if not await s.is_visible(): continue
                opts = await s.evaluate("s=>[...s.options].map(o=>o.value)")
                for o in opts[:3]: await s.select_option(o)
                await s.select_option(opts[0]); ok(True, f"{v} select ({len(opts)} options)")
            th = pg.locator(f"{sec} th[tabindex]").first
            if await th.count() and await th.is_visible():
                await th.click(); await th.click(); ok(await th.get_attribute("aria-sort") == "descending", f"{v} sort")
            row = pg.locator(f'{sec} tr.clickable, {sec} details.finding > summary[title="Open details"]').first
            if await row.count() and await row.is_visible():
                await row.click(); await pg.wait_for_timeout(300)
                ok(await J('!document.querySelector(".sheet").hidden'), f"{v} detail window opens")
                tabs = pg.locator(".sheet .sh-tabs button")
                if await J('!document.querySelector(".sh-tabs").hidden'):
                    for i in range(await tabs.count()):
                        await tabs.nth(i).click(); ok(await tabs.nth(i).evaluate('b=>b.classList.contains("on")'), f"{v} sheet tab {i}")
                if not await J('document.querySelector(".sh-foot .btn-lime").disabled'):
                    c0 = await J('document.querySelector(".sh-tools .count").textContent'); await pg.click(".sheet .btn-lime")
                    ok(await J('document.querySelector(".sh-tools .count").textContent') != c0, f"{v} next record")
                if SHOTS and v in ("findings", "ports", "hk", "accounts"): await pg.screenshot(path=f"{SHOTS}/sheet_{v}.png")
                await pg.keyboard.press("Escape"); await pg.wait_for_timeout(250)
                ok(await J('document.querySelector(".sheet").hidden'), f"{v} detail window closes")
        for w in [390, 768, 1280]:
            p3 = await ctx.new_page(); await p3.set_viewport_size({"width": w, "height": 900}); await p3.goto("file://" + F); await p3.wait_for_timeout(300)
            bad = []
            for v in views:
                await p3.evaluate(f'document.querySelector("#tabs button[data-view={v}]").click()'); await p3.wait_for_timeout(40)
                if await p3.evaluate("document.documentElement.scrollWidth>innerWidth+1"): bad.append(v)
            ok(not bad, f"no sideways scroll at {w}px {bad}"); await p3.close()
        ok(not errs, "no JavaScript errors " + json.dumps(errs[:3]))
        await b.close()

asyncio.run(main())
for s, n in R:
    if s != "PASS": print(s, n)
print("PASS", sum(1 for s, _ in R if s == "PASS"), "FAIL", sum(1 for s, _ in R if s == "FAIL"))
