# Aegis Browser

A lightweight headless browser for phishing triage. Instead of starting a full Chromium for every suspicious URL, Aegis fetches the page with Chrome's TLS fingerprint, runs its scripts in a Node.js runtime with a DOM and CSS layout, and reports what the page tried to do. If you configure a Lightpanda or Chromium endpoint, heavy pages (48 KB of HTML or more) and pages with script errors are opened there instead.

The full source (TypeScript + Zig: engine, CLI, REST API, dashboard, 102 tests) is private for now. This repo has the benchmark results, a dashboard screenshot and the core files. Read access is available on request.

## How a page is scanned

```mermaid
flowchart LR
    URL["URL"] --> A["Aegis runtime<br/>impit TLS + linkedom DOM + yoga layout"]
    A --> R["Report<br/>verdict, IOCs, HAR / STIX export"]
    Z["Zig scanner<br/>known phishing-kit signatures"] -.->|"optional first pass"| A
    A -.->|"optional: 48 KB+ of HTML or script errors"| F["Lightpanda / Chromium over CDP"]
```

## Results (v0.4.0)

Aegis does not draw pixels, which is where much of its speed comes from. It suits triage (what did this page try to do?), not screenshots or visual testing.

| Page | Aegis (1 thread) | Lightpanda | Playwright (Edge) |
|---|---|---|---|
| Local dynamic SPA | **7.02 ms**, 17.4 MB | 7.99 ms, 26.2 MB | 256.5 ms, 433 MB |
| Local heavy DOM (2,000+ nodes) | 37.0 ms, 197 MB | **13.0 ms**, 28.4 MB | 268.5 ms, 429 MB |
| Wikipedia article (4,197 nodes, live) | 2,988 ms | not run | **618 ms** |

How to read these numbers:

- **Local pages:** average of 30 renders, each in a new page, on Windows 11, 16 cores, Node 24. Lightpanda ran under WSL2.
- **Memory is not like for like.** Aegis runs inside a Node process, so its figure is the memory added on top of Node itself. Lightpanda and Playwright are whole-process figures.
- **Live sites:** Aegis was faster than Playwright on 10 of the 11 tested, and lost on Wikipedia. Each site was loaded once and Aegis skips media, so treat this as indicative.

Other checks:

- **TLS / HTTP2:** matches Chrome 131 through `impit` (JA4 checked on tls.peet.ws).
- **bot.sannysoft.com:** 1 failed check, vs 4 for headless Playwright (Edge). Aegis emulates the browser properties these checks read, so a phishing page that hides from bots still shows its content.
- **Zig pre-filter:** 959.6 MB/s for the scan itself, 596.7 MB/s including the round trip to the scanner process.

## Dashboard

The `/ui` dashboard scanning a local test phishing page: plain HTTP vs browser diff, then the findings.

![Dashboard](assets/demo.png)

## Code to read first

The SSRF guard and its tests are the quickest read; the sandbox is the most involved. These are excerpts: they import modules from the private repo, so they don't build on their own.

- [`code-highlights/native/aegis-scan.zig`](code-highlights/native/aegis-scan.zig) — Zig pre-filter (byte-dispatch tables + vectorized search)
- [`code-highlights/src/cdp/server.ts`](code-highlights/src/cdp/server.ts) — CDP server, so Playwright can connect with `connectOverCDP`
- [`code-highlights/src/runtime/sandbox.ts`](code-highlights/src/runtime/sandbox.ts) — script runtime on `node:vm` with browser APIs and a Proxy membrane. `node:vm` is not a security boundary, so untrusted pages should run in the opt-in `--isolated` mode (a separate Node process with restricted permissions) or the hardened container
- [`code-highlights/src/network/ssrf.ts`](code-highlights/src/network/ssrf.ts) — SSRF guard (private, loopback and cloud-metadata addresses), on by default in the REST API
- [`code-highlights/src/queue/sqlite-queue.ts`](code-highlights/src/queue/sqlite-queue.ts) — SQLite job queue that re-queues interrupted jobs after a restart when given a database file (in-memory by default)
- [`code-highlights/test/ssrf.test.ts`](code-highlights/test/ssrf.test.ts) — SSRF tests
