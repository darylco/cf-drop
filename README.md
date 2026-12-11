# cf-drop

[中文文档](./README.zh-CN.md)

**Zero-login, zero-pairing WebRTC P2P file & text transfer with end-to-end encrypted (ECDH P-256 + AES-256-GCM) text & emergency small-file relay — running in a single file on Cloudflare Workers Free + SQLite Durable Objects.**

Open the page on two devices (even across different networks / 5G & broadband), see each other immediately, and drop files or text directly between browsers. Close the tab and everything in memory vanishes.

## Highlights

- **Zero Login, Zero Pairing**: Opens directly into a default lobby; optionally append `#room-name` to the URL for a private room.
- **P2P First (WebRTC DataChannel)**: Uses STUN hole-punching (`DTLS/SCTP` encrypted) for direct browser-to-browser transfer across LAN or public internet (IPv4 & IPv6) with zero server bandwidth cost.
- **E2EE Instant Text & Emergency Small-File Relay**:
  - **Text**: Uses P2P when open; otherwise falls back immediately to `ECDH P-256 + AES-256-GCM` end-to-end encrypted relay (`≤ 2,000` chars, `≤ 30` msgs/min/device).
  - **Emergency File Relay (`≤ 50 MB`)**: Always tries pure P2P first. Only if P2P fails (e.g. symmetric NAT), offers a one-click encrypted emergency relay button (`≤ 50 MB` per file, `≤ 100 MB` rolling hourly quota per device).
  - The server never sees plaintext filenames, file contents, or messages — and never stores files on disk, R2, or KV.
- **Minimalist Obsidian UI**: Single-file responsive dark interface with linear SVG icons, drag-and-drop anywhere, `Ctrl+V` clipboard paste (screenshots, files, text), smart URL auto-detection with a one-click new-tab **Open** button (`http(s)://`, bare domains, IPv4 addresses), subtle Web Audio notifications, Screen Wake Lock, and collapsible P2P path / proxy-TUN diagnostics.
- **Production Hardening Built In**:
  - Automatic HTTP → HTTPS `301` redirect + HSTS header (`localhost` exempt for dev).
  - `X-Robots-Tag: noindex, nofollow, noarchive` + `/robots.txt` disallowing crawlers.
  - Strict `Origin` & bot User-Agent validation on WebSocket upgrades.
  - Persistent client ID deduplication (prevents duplicate mobile device cards after backgrounding/reconnecting).
  - 15-minute idle hibernation alarm, stall watchdog (12s warning / 25s auto-abort), and bidirectional cancel/retry.
- **100% Cloudflare Workers Free Friendly**: Requires zero paid add-ons (no R2, no KV, no TURN subscription). Uses only Workers + SQLite-backed Durable Objects (hibernatable WebSockets).

## Architecture

```text
Browser A  <====== WebRTC DataChannel (DTLS/SCTP Direct P2P) ======>  Browser B
    │                                                                      │
    └── WSS (Signaling / ECDH PubKey / E2EE Ciphertext Relay) ─────────────┘
                                  │
                   Cloudflare Worker + DropRoom DO
                  (No file storage · Memory passthrough)
```

- **Zero Server File Storage**: No files or messages are ever persisted on Cloudflare. Only per-device rolling hourly relay byte counters are persisted in DO SQLite storage to enforce anti-abuse quotas.
- **Ephemeral Client State**: Incoming file chunks, text history, and ECDH private keys exist strictly in tab memory and are discarded as soon as you refresh or close the page.

## Quick Deploy

### Prerequisites

- A free [Cloudflare](https://dash.cloudflare.com/) account
- Node.js 18+

### 1. Clone & Deploy

```bash
git clone https://github.com/coanda-zhong/cf-drop.git
cd cf-drop
npm install
npx wrangler login
npm run deploy
```

Wrangler will create the `cf-drop` Worker and run the `v1` SQLite Durable Object migration for `DropRoom`.

### 2. Optional: Bind a Custom Domain

Edit `wrangler.jsonc`:

```jsonc
  "workers_dev": false,
  "routes": [
    {
      "pattern": "drop.example.com",
      "custom_domain": true
    }
  ],
```

Then deploy again with `npm run deploy`. Cloudflare automatically provisions TLS certificates, and the Worker enforces HTTPS `301` redirects automatically.

### Local Development

```bash
npm run dev
```

## Built-in Safety Limits

| Limit | Default Value | Purpose |
| --- | --- | --- |
| Max peers per room | `8` | Prevents lobby flooding |
| Max signaling frame | `16 KB` | Protects WebSocket memory |
| E2EE text relay | `≤ 2,000 chars`, `30 / min / device` | Instant text fallback without abuse |
| E2EE emergency file relay | `≤ 50 MB / file`, `100 MB / hour / device` | Emergency NAT fallback within CF Free limits |
| Idle hibernation | `15 min` | Saves Workers/DO free-tier quota |

All constants are cleanly declared at the top of [src/worker.js](./src/worker.js) if you want to customize them.

## License

[MIT](./LICENSE) © 2026 Daryl
