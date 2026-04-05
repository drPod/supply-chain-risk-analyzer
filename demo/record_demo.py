#!/usr/bin/env python3
"""Record a full demo video using Playwright with video capture."""

import time
from playwright.sync_api import sync_playwright

SITE = "https://supply-chain-frontend-nu.vercel.app/"
VIDEO_DIR = "demo/video"

def wait(seconds):
    time.sleep(seconds)

def run():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1920, "height": 1080},
            record_video_dir=VIDEO_DIR,
            record_video_size={"width": 1920, "height": 1080},
        )
        page = context.new_page()
        page.set_default_timeout(60000)

        # ── SEGMENT 1: Intro + Heatmap (18s) ──────────────
        print("1/9 Intro + Heatmap...")
        page.goto(SITE, wait_until="domcontentloaded", timeout=60000)
        wait(15)  # Let graph fully render and settle

        # Slow orbit around the graph
        for i in range(30):
            page.mouse.move(960 + i * 5, 540)
            wait(0.1)
        wait(5)

        # ── SEGMENT 2: Heatmap details (22s) ──────────────
        print("2/9 Heatmap exploration...")
        # Scroll leaderboard
        page.evaluate("document.getElementById('lb-entries').scrollTop = 100")
        wait(2)
        page.evaluate("document.getElementById('lb-entries').scrollTop = 0")
        wait(3)

        # Click on #2 debug in leaderboard to focus
        entries = page.query_selector_all(".lb-entry")
        if len(entries) > 1:
            entries[1].click()  # debug
            wait(4)

        # ── SEGMENT 3: Detail panel (12s) ──────────────────
        print("3/9 Detail panel...")
        search = page.locator("input#search-input")
        search.fill("lodash")
        search.press("Enter")
        wait(3)
        # Detail panel should be open
        wait(6)

        # ── SEGMENT 4: Simulate compromise (15s) ──────────
        print("4/9 Simulate compromise...")
        sim_btn = page.locator("text=Simulate Compromise")
        if sim_btn.is_visible():
            sim_btn.click()
        wait(10)  # Watch cascade

        # ── SEGMENT 5: Multi-agent investigation (38s) ─────
        print("5/9 Multi-agent investigation...")
        # Reset first
        page.locator("text=Reset").click()
        wait(2)

        # Search debug and open detail
        search.fill("debug")
        search.press("Enter")
        wait(2)

        # Click investigate
        inv_btn = page.locator("text=Investigate with Agents")
        if inv_btn.is_visible():
            inv_btn.click()
        wait(35)  # Agents working — longest segment

        # Close investigation
        page.locator("#investigate-modal .modal-close").click()
        wait(2)

        # ── SEGMENT 6: Attack replays (20s) ───────────────
        print("6/9 Attack replays...")
        page.locator("text=Reset").click()
        wait(1)
        page.locator("text=Attack Replays").click()
        wait(2)

        # Select colors.js
        page.locator("text=The colors.js Sabotage").click()
        wait(4)

        # Play replay
        play_btn = page.locator("text=Play Replay")
        if play_btn.is_visible():
            play_btn.click()
        wait(12)

        # ── SEGMENT 7: Scanner (18s) ──────────────────────
        print("7/9 Scanner...")
        page.locator("text=Reset").click()
        wait(1)
        page.locator("#btn-scanner").click()
        wait(2)

        # Click Try Express
        page.locator("text=Try Express").click()
        wait(8)

        # Scroll results
        results = page.query_selector("#results-content")
        if results:
            page.evaluate("document.getElementById('results-content').scrollTop = 200")
            wait(3)
            page.evaluate("document.getElementById('results-content').scrollTop = 0")
        wait(3)

        # ── SEGMENT 8: Tech overview (zoom out) (24s) ─────
        print("8/9 Tech overview...")
        page.locator("text=Reset").click()
        wait(1)
        page.locator("text=Risk Heatmap").click()
        wait(8)

        # Slow pan across graph
        for i in range(40):
            page.mouse.move(400 + i * 8, 540 + (i % 10) * 3)
            wait(0.15)
        wait(6)

        # ── SEGMENT 9: Closing (10s) ──────────────────────
        print("9/9 Closing...")
        wait(8)

        # Done — close to finalize video
        print("Finalizing video...")
        context.close()
        browser.close()

        print(f"\nVideo saved to {VIDEO_DIR}/")
        print("Next: combine with audio using ffmpeg")

if __name__ == "__main__":
    run()
