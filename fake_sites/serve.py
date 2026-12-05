#!/usr/bin/env python3
"""Cross-platform fake_sites launcher (Windows / macOS / Linux).

Serves every fake login page on its fixed port so VerifyEye can be tested
against them. LOCAL TEST FIXTURES ONLY — these impersonate brands to prove our
own detector works; none are ever deployed.

Usage:
    python serve.py          # start every site (Ctrl+C stops them all)

This is the portable twin of serve.sh (which is bash-only) so it runs on the
Windows attacker machine too. Binds 0.0.0.0 so victims on the LAN can reach it.
"""
import functools
import http.server
import os
import socketserver
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))

# site folder -> port (mirror of serve.sh). Add a site here and it just works.
SITES = {
    "claude": 5500,
    "claude-popup": 5550,
    "spa-test": 5600,
    "google": 5700,
    "netflix": 5800,
    "tiktok": 5900,
    "apple": 6100,
    "amazon": 6200,
    "interview": 6300,
}


def _serve(site: str, port: int) -> None:
    folder = os.path.join(HERE, site)
    if not os.path.isdir(folder):
        print(f"  (skip {site} - no folder)")
        return
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=folder)
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    try:
        httpd = socketserver.ThreadingTCPServer(("0.0.0.0", port), handler)
    except OSError as e:
        print(f"  (skip {site}:{port} - {e})")
        return
    httpd.daemon_threads = True
    print(f"  {site} -> http://0.0.0.0:{port}")
    httpd.serve_forever()


def main() -> int:
    print("Starting fake sites (LOCAL TEST FIXTURES ONLY):")
    for site, port in SITES.items():
        threading.Thread(target=_serve, args=(site, port), daemon=True).start()
    print("all fake sites up. Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nstopping all fake sites.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
