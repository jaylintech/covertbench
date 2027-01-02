#!/usr/bin/env python3
"""Reproducible headless browser driver for covertbench benign TLS 1.3 + HTTP/3 corpus generation."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright


def load_sites(path: Path, max_sites: int) -> list[str]:
    sites: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        sites.append(line)
        if max_sites > 0 and len(sites) >= max_sites:
            break
    return sites


def run_browser(playwright, browser_name: str, sites: list[str], rounds: int, dwell_sec: float, timeout_ms: int) -> dict:
    if browser_name == "firefox":
        browser = playwright.firefox.launch(
            headless=True,
            firefox_user_prefs={
                "network.http.http3.enable": True,
                "network.dns.disablePrefetch": False,
            },
        )
    elif browser_name == "chromium":
        browser = playwright.chromium.launch(
            headless=True,
            args=["--enable-quic"],
        )
    else:
        raise ValueError(f"unsupported browser: {browser_name}")

    version = browser.version
    attempted = 0
    succeeded = 0
    failed = 0
    start = time.monotonic()

    # Keep one persistent context across rounds so Alt-Svc (HTTP/3) and TLS 1.3 session tickets
    # carry naturally from Round 1 into Round 2+.
    context = browser.new_context(
        viewport={"width": 1366, "height": 768},
        ignore_https_errors=False,
    )
    page = context.new_page()
    page.set_default_navigation_timeout(timeout_ms)
    page.set_default_timeout(timeout_ms)

    try:
        for rnd in range(1, rounds + 1):
            print(f"[{browser_name} {version}] round {rnd}/{rounds} ({len(sites)} sites)", flush=True)
            for idx, url in enumerate(sites, start=1):
                attempted += 1
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    # Brief dwell + scroll triggers lazy-loaded subresources and realistic HTTP/2 & HTTP/3 flows.
                    if dwell_sec > 0:
                        time.sleep(dwell_sec * 0.5)
                    try:
                        page.evaluate("window.scrollTo(0, Math.min(document.body.scrollHeight, 1200))")
                    except Exception:
                        pass
                    if dwell_sec > 0:
                        time.sleep(dwell_sec * 0.5)
                    succeeded += 1
                except Exception as exc:
                    failed += 1
                    print(f"  [{browser_name} r{rnd} {idx}/{len(sites)}] WARN {url}: {exc.__class__.__name__}", file=sys.stderr, flush=True)
    finally:
        context.close()
        browser.close()

    return {
        "browser": browser_name,
        "version": version,
        "rounds": rounds,
        "attempted": attempted,
        "succeeded": succeeded,
        "failed": failed,
        "duration_sec": round(time.monotonic() - start, 2),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Drive real Firefox/Chromium for reproducible benign TLS/QUIC captures.")
    parser.add_argument("--sites", default="/corpora/sites.txt", help="Path to newline-separated URL list")
    parser.add_argument("--browsers", default="firefox,chromium", help="Comma-separated browser list (firefox,chromium)")
    parser.add_argument("--rounds", type=int, default=2, help="Number of passes over sites per browser")
    parser.add_argument("--dwell-sec", type=float, default=2.0, help="Seconds to dwell per page")
    parser.add_argument("--timeout-ms", type=int, default=15000, help="Per-page navigation timeout in ms")
    parser.add_argument("--max-sites", type=int, default=0, help="Optional cap on number of sites (0 = all)")
    parser.add_argument("--manifest", default="/cap/corpus-manifest.json", help="Output path for corpus manifest JSON")
    args = parser.parse_args()

    sites_path = Path(args.sites)
    sites = load_sites(sites_path, args.max_sites)
    if not sites:
        print(f"error: no sites loaded from {sites_path}", file=sys.stderr)
        return 1

    browsers = [b.strip().lower() for b in args.browsers.split(",") if b.strip()]
    started_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.monotonic()
    results = []

    with sync_playwright() as p:
        for b in browsers:
            results.append(run_browser(p, b, sites, args.rounds, args.dwell_sec, args.timeout_ms))

    manifest = {
        "schema_version": "1.0",
        "kind": "benign-browser-corpus",
        "timestamp_utc": started_utc,
        "sites_file": sites_path.name,
        "site_count": len(sites),
        "rounds": args.rounds,
        "dwell_sec": args.dwell_sec,
        "total_duration_sec": round(time.monotonic() - t0, 2),
        "browsers": results,
    }

    if args.manifest:
        out_path = Path(args.manifest)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(manifest, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
