import { DurableObject } from "cloudflare:workers";

const MAX_PEERS_PER_ROOM = 8;
const MAX_SIGNAL_BYTES = 16 * 1024;                 // 16 KB for WebRTC signaling
const MAX_RELAY_TEXT_BYTES = 10 * 1024;             // 10 KB ciphertext envelope (~2000 Chinese chars)
const MAX_RELAY_CTRL_BYTES = 4 * 1024;              // 4 KB for relay file offer/accept/ack/done
const MAX_RELAY_CHUNK_FRAME_BYTES = 112 * 1024;     // 112 KB WS JSON envelope (~64 KB encrypted chunk base64)
const MAX_RELAY_CHUNK_RAW_BYTES = 72 * 1024;        // 72 KB decoded ciphertext max per chunk
const MAX_TEXT_RELAY_PER_MIN = 30;                  // 30 relayed texts / min / device
const MAX_RELAY_FILE_BYTES = 50 * 1024 * 1024;      // 50 MB max single file emergency relay
const MAX_RELAY_BYTES_PER_HOUR = 100 * 1024 * 1024; // 100 MB rolling 1-hour cap / device
const HOUR_MS = 60 * 60 * 1000;
const MIN_MS = 60 * 1000;
const IDLE_TIMEOUT_MS = 15 * 60 * 1000;
const ALARM_INTERVAL_MS = 5 * 60 * 1000;
const ALLOWED_SIGNAL_TYPES = new Set(["offer", "answer", "candidate"]);
const ALLOWED_RELAY_FILE_CTRL = new Set([
  "relay-file-offer",
  "relay-file-accept",
  "relay-file-reject",
  "relay-file-cancel",
  "relay-file-ack",
  "relay-file-done",
]);
const BOT_UA_RE = /bot|crawler|spider|scrapy|curl|wget|python-requests|go-http-client|libwww|nikto|sqlmap/i;

function sanitizeText(value, fallback, maxLen) {
  if (typeof value !== "string") return fallback;
  const cleaned = value.replace(/[\x00-\x1f\x7f<>]/g, "").trim().slice(0, maxLen);
  return cleaned || fallback;
}

function sanitizeRoom(raw) {
  if (typeof raw !== "string") return "lobby";
  const cleaned = raw.toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 32);
  return cleaned || "lobby";
}

function sanitizePubJwk(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (raw.kty !== "EC" || raw.crv !== "P-256") return null;
  if (typeof raw.x !== "string" || typeof raw.y !== "string") return null;
  if (raw.x.length > 80 || raw.y.length > 80) return null;
  return { kty: "EC", crv: "P-256", x: raw.x, y: raw.y };
}

function isAllowedOrigin(origin, requestUrl) {
  if (!origin) return false;
  try {
    const o = new URL(origin);
    if (o.origin === requestUrl.origin) return true;
    if ((o.hostname === "localhost" || o.hostname === "127.0.0.1") && (o.protocol === "http:" || o.protocol === "https:")) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export class DropRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    this.quotaCache = new Map();
    this.relayQueues = new Map();
  }

  enqueueRelay(senderId, fn) {
    const prev = this.relayQueues.get(senderId) || Promise.resolve();
    const next = prev.then(fn, fn).finally(() => {
      if (this.relayQueues.get(senderId) === next) {
        this.relayQueues.delete(senderId);
      }
    });
    this.relayQueues.set(senderId, next);
    return next;
  }

  async getHourlyQuota(quotaKey, now) {
    let q = this.quotaCache.get(quotaKey);
    if (!q) {
      const stored = await this.ctx.storage.get("q:" + quotaKey);
      if (stored && typeof stored === "object") {
        q = { windowStart: stored.windowStart || now, bytes: stored.bytes || 0, dirtyBytes: 0 };
      } else {
        q = { windowStart: now, bytes: 0, dirtyBytes: 0 };
      }
      this.quotaCache.set(quotaKey, q);
    }
    if (now - q.windowStart >= HOUR_MS) {
      q.windowStart = now;
      q.bytes = 0;
      q.dirtyBytes = 0;
    }
    return q;
  }

  async recordHourlyQuota(quotaKey, addBytes, now, forcePersist) {
    const q = await this.getHourlyQuota(quotaKey, now);
    q.bytes += addBytes;
    q.dirtyBytes += addBytes;
    if (forcePersist || q.dirtyBytes >= 1024 * 1024) {
      q.dirtyBytes = 0;
      await this.ctx.storage.put("q:" + quotaKey, { windowStart: q.windowStart, bytes: q.bytes });
    }
    return q;
  }

  async fetch(request) {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }

    const url = new URL(request.url);
    const room = sanitizeRoom(url.searchParams.get("room"));
    const clientId = sanitizeText(url.searchParams.get("cid"), "", 32).replace(/[^a-zA-Z0-9_-]/g, "");
    const activeSockets = this.ctx.getWebSockets();

    let pubJwk = null;
    const rawPub = url.searchParams.get("pub");
    if (rawPub && rawPub.length <= 320) {
      try {
        pubJwk = sanitizePubJwk(JSON.parse(rawPub));
      } catch {}
    }

    const evictedIds = [];
    const survivingSockets = [];
    for (const ws of activeSockets) {
      const att = ws.deserializeAttachment();
      if (clientId && att && att.cid && att.cid === clientId) {
        evictedIds.push(att.id);
        ws.serializeAttachment({ ...att, replaced: true });
        this.safeSend(ws, { type: "replaced" });
        try { ws.close(4002, "Replaced by newer connection"); } catch {}
      } else {
        survivingSockets.push(ws);
      }
    }

    if (survivingSockets.length >= MAX_PEERS_PER_ROOM) {
      return new Response("Room full", { status: 429 });
    }

    const peerId = crypto.randomUUID().slice(0, 8);
    const now = Date.now();
    const peerMeta = {
      id: peerId,
      cid: clientId,
      pub: pubJwk,
      name: sanitizeText(url.searchParams.get("name"), "设备-" + peerId.slice(0, 4), 24),
      device: sanitizeText(url.searchParams.get("device"), "浏览器", 24),
      net: {
        ip: sanitizeText(request.headers.get("X-Drop-IP"), "", 64),
        country: sanitizeText(request.headers.get("X-Drop-Country"), "", 12),
        city: sanitizeText(request.headers.get("X-Drop-City"), "", 32),
        org: sanitizeText(request.headers.get("X-Drop-Org"), "", 48),
      },
      textWindowStart: now,
      textCount: 0,
      joinedAt: now,
      lastActive: now,
    };

    const existingPeers = [];
    for (const ws of survivingSockets) {
      const att = ws.deserializeAttachment();
      if (att && att.id) {
        existingPeers.push({
          id: att.id,
          cid: att.cid || "",
          pub: att.pub || null,
          name: att.name,
          device: att.device,
          net: att.net || null,
        });
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server, [peerId]);
    server.serializeAttachment(peerMeta);

    const existingAlarm = await this.ctx.storage.getAlarm();
    if (!existingAlarm) {
      await this.ctx.storage.setAlarm(now + ALARM_INTERVAL_MS);
    }

    for (const oldId of evictedIds) {
      this.broadcastExcept(peerId, { type: "peer-left", id: oldId });
    }

    this.safeSend(server, {
      type: "welcome",
      room,
      self: {
        id: peerMeta.id,
        cid: peerMeta.cid,
        pub: peerMeta.pub,
        name: peerMeta.name,
        device: peerMeta.device,
        net: peerMeta.net,
      },
      peers: existingPeers,
      limits: {
        maxPeers: MAX_PEERS_PER_ROOM,
        idleMinutes: Math.round(IDLE_TIMEOUT_MS / 60000),
        textRelayPerMin: MAX_TEXT_RELAY_PER_MIN,
        fileRelayMaxBytes: MAX_RELAY_FILE_BYTES,
        fileRelayHourlyBytes: MAX_RELAY_BYTES_PER_HOUR,
      },
    });

    this.broadcastExcept(peerId, {
      type: "peer-joined",
      peer: {
        id: peerMeta.id,
        cid: peerMeta.cid,
        pub: peerMeta.pub,
        name: peerMeta.name,
        device: peerMeta.device,
        net: peerMeta.net,
      },
    });

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== "string") {
      try { ws.close(1003, "Binary frames are not allowed"); } catch {}
      return;
    }

    const byteLen = new TextEncoder().encode(message).byteLength;
    if (byteLen > MAX_RELAY_CHUNK_FRAME_BYTES) {
      this.safeSend(ws, { type: "error", message: "消息超过单帧最大限制，已断开连接" });
      try { ws.close(1009, "Message exceeds max frame limit"); } catch {}
      return;
    }

    let data;
    try { data = JSON.parse(message); } catch { return; }
    if (!data || typeof data !== "object") return;

    const sender = ws.deserializeAttachment();
    if (!sender || !sender.id) {
      try { ws.close(1008, "Invalid session"); } catch {}
      return;
    }

    const now = Date.now();
    let attDirty = false;
    if (now - (sender.lastActive || 0) > 30_000) {
      sender.lastActive = now;
      attDirty = true;
    }

    if (data.type === "ping") {
      if (attDirty) ws.serializeAttachment(sender);
      this.safeSend(ws, { type: "pong", ts: now });
      return;
    }

    if (data.type === "rename") {
      if (byteLen > MAX_SIGNAL_BYTES) return;
      const nextName = sanitizeText(data.name, sender.name, 24);
      if (nextName !== sender.name) {
        sender.name = nextName;
        sender.lastActive = now;
        ws.serializeAttachment(sender);
        this.broadcastExcept(sender.id, {
          type: "peer-updated",
          peer: { id: sender.id, name: sender.name, device: sender.device },
        });
      } else if (attDirty) {
        ws.serializeAttachment(sender);
      }
      return;
    }

    if (data.type === "signal") {
      if (byteLen > MAX_SIGNAL_BYTES) {
        this.safeSend(ws, { type: "error", message: "信令消息超过 16KB 限制，已断开连接" });
        try { ws.close(1009, "Message exceeds 16KB signaling limit"); } catch {}
        return;
      }
      if (attDirty) ws.serializeAttachment(sender);
      if (typeof data.to !== "string" || !ALLOWED_SIGNAL_TYPES.has(data.signalType) || !data.payload || typeof data.payload !== "object") {
        return;
      }
      const targets = this.ctx.getWebSockets(data.to);
      if (!targets || targets.length === 0) return;
      this.safeSend(targets[0], {
        type: "signal",
        from: sender.id,
        signalType: data.signalType,
        payload: data.payload,
      });
      return;
    }

    if (data.type === "relay-text") {
      if (byteLen > MAX_RELAY_TEXT_BYTES) {
        this.safeSend(ws, { type: "relay-error", id: data.id, message: "文字超出 2000 字中转上限" });
        return;
      }
      if (now - (sender.textWindowStart || 0) >= MIN_MS) {
        sender.textWindowStart = now;
        sender.textCount = 0;
      }
      if ((sender.textCount || 0) >= MAX_TEXT_RELAY_PER_MIN) {
        this.safeSend(ws, { type: "relay-error", id: data.id, message: "文字中转触发限流（每分钟最多 30 条）" });
        return;
      }
      if (typeof data.to !== "string" || typeof data.iv !== "string" || typeof data.ct !== "string") return;
      const targets = this.ctx.getWebSockets(data.to);
      if (!targets || targets.length === 0) {
        this.safeSend(ws, { type: "relay-error", id: data.id, message: "目标设备已离线" });
        return;
      }
      sender.textCount = (sender.textCount || 0) + 1;
      sender.lastActive = now;
      ws.serializeAttachment(sender);
      this.safeSend(targets[0], {
        type: "relay-text",
        from: sender.id,
        id: sanitizeText(data.id, "t_relay", 24),
        iv: data.iv,
        ct: data.ct,
      });
      this.safeSend(ws, { type: "relay-text-ok", id: data.id });
      return;
    }

    if (ALLOWED_RELAY_FILE_CTRL.has(data.type)) {
      if (byteLen > MAX_RELAY_CTRL_BYTES) return;
      if (typeof data.to !== "string" || typeof data.id !== "string") return;
      await this.enqueueRelay(sender.id, async () => {
        if (attDirty) ws.serializeAttachment(sender);
        const targets = this.ctx.getWebSockets(data.to);
        if (!targets || targets.length === 0) {
          if (data.type === "relay-file-offer") {
            this.safeSend(ws, { type: "relay-error", id: data.id, message: "目标设备已离线" });
          }
          return;
        }

        if (data.type === "relay-file-offer") {
          const size = Number(data.size);
          if (!Number.isFinite(size) || size < 0 || size > MAX_RELAY_FILE_BYTES) {
            this.safeSend(ws, { type: "relay-error", id: data.id, message: "应急中转仅支持 ≤ 50 MB 的文件" });
            return;
          }
          const quotaKey = sender.cid || sender.net?.ip || sender.id;
          const q = await this.getHourlyQuota(quotaKey, now);
          if (q.bytes + size > MAX_RELAY_BYTES_PER_HOUR) {
            const remainMB = Math.max(0, (MAX_RELAY_BYTES_PER_HOUR - q.bytes) / (1024 * 1024)).toFixed(1);
            this.safeSend(ws, {
              type: "relay-error",
              id: data.id,
              message: "超出每小时 100 MB 应急中转总额度（当前剩余约 " + remainMB + " MB）",
            });
            return;
          }
          if (typeof data.iv !== "string" || typeof data.ct !== "string") return;
          this.safeSend(targets[0], {
            type: "relay-file-offer",
            from: sender.id,
            id: sanitizeText(data.id, "rf", 24),
            size,
            iv: data.iv,
            ct: data.ct,
          });
          return;
        }

        if (data.type === "relay-file-done") {
          const quotaKey = sender.cid || sender.net?.ip || sender.id;
          await this.recordHourlyQuota(quotaKey, 0, now, true);
        }

        this.safeSend(targets[0], {
          type: data.type,
          from: sender.id,
          id: sanitizeText(data.id, "rf", 24),
          ackSeq: typeof data.ackSeq === "number" ? data.ackSeq : undefined,
          totalChunks: typeof data.totalChunks === "number" ? data.totalChunks : undefined,
        });
      });
      return;
    }

    if (data.type === "relay-file-chunk") {
      if (typeof data.to !== "string" || typeof data.id !== "string" || typeof data.iv !== "string" || typeof data.ct !== "string") {
        return;
      }
      const approxBytes = Math.ceil((data.ct.length * 3) / 4);
      if (approxBytes > MAX_RELAY_CHUNK_RAW_BYTES) {
        this.safeSend(ws, { type: "relay-error", id: data.id, message: "中转分片超限" });
        return;
      }
      await this.enqueueRelay(sender.id, async () => {
        const quotaKey = sender.cid || sender.net?.ip || sender.id;
        const q = await this.getHourlyQuota(quotaKey, now);
        if (q.bytes + approxBytes > MAX_RELAY_BYTES_PER_HOUR) {
          this.safeSend(ws, { type: "relay-error", id: data.id, message: "已达到每小时 100 MB 应急中转上限，传输中止" });
          return;
        }
        const targets = this.ctx.getWebSockets(data.to);
        if (!targets || targets.length === 0) {
          this.safeSend(ws, { type: "relay-error", id: data.id, message: "目标设备已离线" });
          return;
        }
        await this.recordHourlyQuota(quotaKey, approxBytes, now, false);
        if (attDirty) ws.serializeAttachment(sender);
        this.safeSend(targets[0], {
          type: "relay-file-chunk",
          from: sender.id,
          id: sanitizeText(data.id, "rf", 24),
          seq: typeof data.seq === "number" ? data.seq : 0,
          iv: data.iv,
          ct: data.ct,
        });
      });
    }
  }

  async webSocketClose(ws) {
    this.handleDisconnect(ws);
  }

  async webSocketError(ws) {
    this.handleDisconnect(ws);
  }

  async alarm() {
    const sockets = this.ctx.getWebSockets();
    if (sockets.length === 0) return;

    const now = Date.now();
    let remaining = 0;

    for (const ws of sockets) {
      const att = ws.deserializeAttachment();
      const lastActive = att?.lastActive || att?.joinedAt || 0;
      if (now - lastActive > IDLE_TIMEOUT_MS) {
        this.safeSend(ws, { type: "idle-timeout" });
        try { ws.close(4000, "Idle timeout"); } catch {}
        if (att?.id) {
          this.broadcastExcept(att.id, { type: "peer-left", id: att.id });
        }
      } else {
        remaining++;
      }
    }

    if (remaining > 0) {
      await this.ctx.storage.setAlarm(now + ALARM_INTERVAL_MS);
    }
  }

  handleDisconnect(ws) {
    const att = ws.deserializeAttachment();
    if (att && att.id && !att.replaced) {
      this.broadcastExcept(att.id, { type: "peer-left", id: att.id });
    }
    try { ws.close(1000, "Closed"); } catch {}
  }

  safeSend(ws, payload) {
    try { ws.send(JSON.stringify(payload)); } catch {}
  }

  broadcastExcept(exceptId, payload) {
    const raw = JSON.stringify(payload);
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.id !== exceptId) {
        try { ws.send(raw); } catch {}
      }
    }
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isLocalHost = url.hostname === "localhost" || url.hostname === "127.0.0.1";
    if (url.protocol === "http:" && !isLocalHost) {
      url.protocol = "https:";
      return Response.redirect(url.toString(), 301);
    }

    const commonHeaders = {
      "X-Robots-Tag": "noindex, nofollow, noarchive",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...(url.protocol === "https:" ? { "Strict-Transport-Security": "max-age=31536000; includeSubDomains" } : {}),
    };

    if (url.pathname === "/robots.txt") {
      return new Response("User-agent: *\nDisallow: /\n", {
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
      });
    }

    if (url.pathname === "/health") {
      return Response.json(
        {
          ok: true,
          service: "drop-p2p",
          mode: "p2p-primary-with-e2ee-emergency-relay",
          relayEncryption: "ECDH-P256+AES-256-GCM",
          limits: {
            maxPeersPerRoom: MAX_PEERS_PER_ROOM,
            maxSignalBytes: MAX_SIGNAL_BYTES,
            textRelayPerMin: MAX_TEXT_RELAY_PER_MIN,
            textRelayMaxChars: 2000,
            fileRelayMaxMB: Math.round(MAX_RELAY_FILE_BYTES / (1024 * 1024)),
            fileRelayHourlyMB: Math.round(MAX_RELAY_BYTES_PER_HOUR / (1024 * 1024)),
            idleTimeoutMinutes: Math.round(IDLE_TIMEOUT_MS / 60000),
          },
        },
        { headers: commonHeaders }
      );
    }

    if (url.pathname === "/ws") {
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("WebSocket upgrade required", { status: 426, headers: commonHeaders });
      }

      const origin = request.headers.get("Origin");
      if (!isAllowedOrigin(origin, url)) {
        return new Response("Forbidden origin", { status: 403, headers: commonHeaders });
      }

      const ua = request.headers.get("User-Agent") || "";
      if (!ua || BOT_UA_RE.test(ua)) {
        return new Response("Forbidden client", { status: 403, headers: commonHeaders });
      }

      const room = sanitizeRoom(url.searchParams.get("room"));
      const stub = env.DROP_ROOM.getByName(room);
      const fwdHeaders = new Headers(request.headers);
      fwdHeaders.set("X-Drop-IP", request.headers.get("CF-Connecting-IP") || "");
      fwdHeaders.set("X-Drop-Country", request.cf?.country || "");
      fwdHeaders.set("X-Drop-City", request.cf?.city || "");
      fwdHeaders.set("X-Drop-Org", request.cf?.asOrganization || "");
      return stub.fetch(new Request(request, { headers: fwdHeaders }));
    }

    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(HTML_PAGE, {
        headers: {
          ...commonHeaders,
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "Content-Security-Policy":
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' wss: ws:; img-src 'self' data: blob:; base-uri 'none'; frame-ancestors 'none';",
        },
      });
    }

    return new Response("Not Found", { status: 404, headers: commonHeaders });
  },
};

const HTML_PAGE = String.raw`<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no" />
  <meta name="robots" content="noindex, nofollow, noarchive" />
  <title>Drop</title>
  <style>
    :root {
      --bg: #09090b;
      --surface: rgba(24, 24, 27, 0.72);
      --surface-hover: rgba(39, 39, 42, 0.78);
      --surface-solid: #18181b;
      --hairline: rgba(255, 255, 255, 0.08);
      --hairline-hover: rgba(255, 255, 255, 0.16);
      --text: #fafafa;
      --text-2: #a1a1aa;
      --text-3: #71717a;
      --emerald: #34d399;
      --amber: #fbbf24;
      --rose: #fb7185;
      --violet: #a78bfa;
      --radius: 16px;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    html, body {
      height: 100%;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
    }
    body {
      min-height: 100vh;
      background:
        radial-gradient(60% 42% at 50% 0%, rgba(255, 255, 255, 0.045) 0%, transparent 100%),
        var(--bg);
      display: flex;
      flex-direction: column;
    }
    svg { display: block; flex-shrink: 0; }
    .shell {
      width: 100%;
      max-width: 780px;
      margin: 0 auto;
      padding: 20px 18px 40px;
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 24px;
    }

    /* Minimal Top Navigation */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--hairline);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      user-select: none;
    }
    .brand-mark {
      width: 30px;
      height: 30px;
      border-radius: 9px;
      background: var(--text);
      color: var(--bg);
      display: grid;
      place-items: center;
      box-shadow: 0 2px 12px rgba(255, 255, 255, 0.14);
    }
    .brand-name {
      font-size: 16px;
      font-weight: 600;
      letter-spacing: -0.02em;
    }
    .brand-pill {
      font-size: 11px;
      font-weight: 500;
      color: var(--text-2);
      border: 1px solid var(--hairline);
      padding: 2px 7px;
      border-radius: 999px;
      letter-spacing: 0.02em;
    }
    .nav-actions {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }

    /* Refined Buttons & Pills */
    .icon-btn, .pill-btn {
      appearance: none;
      border: 1px solid var(--hairline);
      background: rgba(255, 255, 255, 0.03);
      color: var(--text-2);
      height: 32px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 500;
      font-family: inherit;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      transition: background .16s ease, border-color .16s ease, color .16s ease;
      text-decoration: none;
    }
    .icon-btn { width: 32px; padding: 0; }
    .pill-btn { padding: 0 12px; }
    .icon-btn:hover, .pill-btn:hover {
      background: rgba(255, 255, 255, 0.08);
      border-color: var(--hairline-hover);
      color: var(--text);
    }
    .status-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--amber);
      transition: background .2s, box-shadow .2s;
    }
    .status-dot.online { background: var(--emerald); box-shadow: 0 0 8px rgba(52, 211, 153, 0.65); }
    .status-dot.offline { background: var(--rose); box-shadow: 0 0 8px rgba(251, 113, 133, 0.55); }

    /* Quiet Self Identity Row */
    .identity-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      padding: 0 2px;
    }
    .identity-left {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }
    .device-badge-icon {
      width: 32px;
      height: 32px;
      border-radius: 10px;
      background: rgba(255, 255, 255, 0.04);
      border: 1px solid var(--hairline);
      color: var(--text-2);
      display: grid;
      place-items: center;
    }
    .name-edit-wrap {
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .self-name-input {
      background: transparent;
      border: 1px solid transparent;
      color: var(--text);
      font-size: 14px;
      font-weight: 500;
      font-family: inherit;
      padding: 4px 8px;
      margin-left: -8px;
      border-radius: 8px;
      width: 155px;
      outline: none;
      transition: border-color .16s, background .16s;
    }
    .self-name-input:hover { border-color: var(--hairline); }
    .self-name-input:focus {
      background: var(--surface-solid);
      border-color: var(--hairline-hover);
    }
    .muted-sep { color: var(--text-3); font-size: 12px; }
    .self-sub { font-size: 12px; color: var(--text-3); }
    .net-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 11px;
      color: var(--text-3);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      padding: 4px 10px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.025);
      border: 1px solid var(--hairline);
      max-width: 100%;
    }
    .net-pill.overseas { color: var(--amber); border-color: rgba(251, 191, 36, 0.28); }

    /* Main Stage */
    .stage {
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 24px;
    }
    .section-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 12px;
      padding: 0 2px;
    }
    .section-label {
      font-size: 12px;
      font-weight: 500;
      color: var(--text-3);
      letter-spacing: 0.03em;
      text-transform: uppercase;
    }

    /* Empty Radar State (Apple AirDrop inspired) */
    .empty-stage {
      flex: 1;
      min-height: 300px;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      text-align: center;
      padding: 40px 16px;
      gap: 14px;
    }
    .radar-rings {
      position: relative;
      width: 96px;
      height: 96px;
      display: grid;
      place-items: center;
      margin-bottom: 6px;
    }
    .radar-rings::before, .radar-rings::after {
      content: "";
      position: absolute;
      inset: 0;
      border-radius: 50%;
      border: 1px solid rgba(255, 255, 255, 0.14);
      animation: ripple 3.2s cubic-bezier(0.2, 0.7, 0.2, 1) infinite;
    }
    .radar-rings::after { animation-delay: 1.6s; }
    .radar-core {
      width: 48px;
      height: 48px;
      border-radius: 50%;
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid rgba(255, 255, 255, 0.14);
      display: grid;
      place-items: center;
      color: var(--text);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.1);
    }
    @keyframes ripple {
      0% { transform: scale(0.55); opacity: 0.75; }
      100% { transform: scale(1.65); opacity: 0; }
    }
    .empty-title {
      font-size: 15px;
      font-weight: 500;
      color: var(--text);
      letter-spacing: -0.01em;
    }
    .empty-desc {
      font-size: 13px;
      color: var(--text-3);
      max-width: 360px;
      line-height: 1.6;
    }
    .empty-desc code {
      color: var(--text-2);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
    }

    /* Peer Cards Grid */
    .peers-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
      gap: 14px;
    }
    .peer-card {
      background: var(--surface);
      border: 1px solid var(--hairline);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04);
      border-radius: var(--radius);
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 14px;
      transition: border-color .18s ease, transform .18s ease, background .18s ease;
    }
    .peer-card:hover {
      border-color: var(--hairline-hover);
      background: rgba(28, 28, 32, 0.84);
    }
    .peer-card.dragover {
      border-color: rgba(255, 255, 255, 0.55);
      background: rgba(255, 255, 255, 0.08);
      transform: translateY(-2px);
    }
    .peer-top {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .peer-avatar {
      width: 40px;
      height: 40px;
      border-radius: 12px;
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid var(--hairline);
      color: var(--text);
      display: grid;
      place-items: center;
    }
    .peer-meta { min-width: 0; flex: 1; }
    .peer-name {
      font-size: 15px;
      font-weight: 600;
      letter-spacing: -0.01em;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .peer-device { font-size: 12px; color: var(--text-3); margin-top: 1px; }

    /* Compact Link Status Strip + Expandable Diagnostics */
    .link-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 7px 10px;
      border-radius: 10px;
      background: rgba(255, 255, 255, 0.025);
      border: 1px solid rgba(255, 255, 255, 0.05);
      font-size: 12px;
      color: var(--text-2);
    }
    .link-row.ok { color: #d1fae5; border-color: rgba(52, 211, 153, 0.18); background: rgba(52, 211, 153, 0.06); }
    .link-row.warn { color: #fef3c7; border-color: rgba(251, 191, 36, 0.28); background: rgba(251, 191, 36, 0.08); }
    .link-row.fail { color: #ffe4e6; border-color: rgba(251, 113, 133, 0.25); background: rgba(251, 113, 133, 0.07); }
    .link-left {
      display: flex;
      align-items: center;
      gap: 7px;
      min-width: 0;
    }
    .link-text {
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .mini-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--text-3);
      flex-shrink: 0;
    }
    .link-row.ok .mini-dot { background: var(--emerald); }
    .link-row.warn .mini-dot, .link-row.trying .mini-dot { background: var(--amber); }
    .link-row.fail .mini-dot { background: var(--rose); }
    .diag-toggle {
      appearance: none;
      background: transparent;
      border: none;
      color: var(--text-3);
      cursor: pointer;
      padding: 2px;
      border-radius: 6px;
      display: grid;
      place-items: center;
      transition: color .15s, background .15s;
    }
    .diag-toggle:hover { color: var(--text); background: rgba(255, 255, 255, 0.08); }
    .diag-box {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      line-height: 1.55;
      color: var(--text-3);
      background: rgba(0, 0, 0, 0.28);
      border: 1px solid var(--hairline);
      border-radius: 10px;
      padding: 9px 11px;
      word-break: break-all;
      display: none;
    }
    .diag-box.open { display: block; }
    .diag-box .diag-path { color: var(--text-2); margin-top: 4px; white-space: pre-line; }
    .diag-box .diag-warn { color: var(--amber); margin-top: 6px; font-family: inherit; font-size: 12px; }

    /* Action Buttons */
    .btn {
      appearance: none;
      border: 1px solid var(--hairline);
      background: rgba(255, 255, 255, 0.04);
      color: var(--text);
      height: 36px;
      padding: 0 14px;
      border-radius: 10px;
      font-size: 13px;
      font-weight: 500;
      font-family: inherit;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 7px;
      text-decoration: none;
      transition: background .16s ease, border-color .16s ease, transform .12s ease, opacity .16s ease;
    }
    .btn:hover { background: rgba(255, 255, 255, 0.09); border-color: var(--hairline-hover); }
    .btn:active { transform: scale(0.985); }
    .btn:disabled { opacity: 0.4; cursor: not-allowed; }
    .btn-primary {
      background: var(--text);
      border-color: var(--text);
      color: var(--bg);
      font-weight: 600;
    }
    .btn-primary:hover { background: #e4e4e7; border-color: #e4e4e7; color: var(--bg); }
    .btn-sm { height: 30px; padding: 0 11px; font-size: 12px; border-radius: 8px; }
    .btn-success { background: rgba(52, 211, 153, 0.14); border-color: rgba(52, 211, 153, 0.35); color: #a7f3d0; }
    .btn-success:hover { background: rgba(52, 211, 153, 0.22); border-color: rgba(52, 211, 153, 0.5); }
    .btn-danger { background: rgba(251, 113, 133, 0.12); border-color: rgba(251, 113, 133, 0.3); color: #fecdd3; }
    .btn-danger:hover { background: rgba(251, 113, 133, 0.2); border-color: rgba(251, 113, 133, 0.45); }
    .btn-warn { background: rgba(251, 191, 36, 0.12); border-color: rgba(251, 191, 36, 0.32); color: #fde68a; }
    .btn-warn:hover { background: rgba(251, 191, 36, 0.2); }
    .btn-relay { background: rgba(167, 139, 250, 0.14); border-color: rgba(167, 139, 250, 0.38); color: #ede9fe; }
    .btn-relay:hover { background: rgba(167, 139, 250, 0.24); border-color: rgba(167, 139, 250, 0.55); }
    .peer-actions {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }

    /* Transfers Panel (Hidden until non-empty) */
    .transfers-wrap { display: none; }
    .transfers-wrap.has-items { display: block; }
    .queue-list { display: flex; flex-direction: column; gap: 10px; }
    .transfer-item {
      background: var(--surface);
      border: 1px solid var(--hairline);
      border-radius: 14px;
      padding: 14px 16px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      transition: border-color .18s;
    }
    .transfer-item.status-pending { border-color: rgba(251, 191, 36, 0.38); }
    .transfer-item.status-done { border-color: rgba(52, 211, 153, 0.22); }
    .transfer-item.status-error, .transfer-item.status-rejected {
      border-color: rgba(251, 113, 133, 0.4);
      background: rgba(251, 113, 133, 0.04);
    }
    .transfer-item.status-stalled { border-color: rgba(251, 191, 36, 0.45); }
    .transfer-top {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .transfer-title {
      font-size: 13.5px;
      font-weight: 500;
      display: inline-flex;
      align-items: center;
      gap: 7px;
      word-break: break-all;
    }
    .transfer-size { color: var(--text-3); font-weight: 400; font-size: 12px; }
    .transfer-meta { font-size: 12px; color: var(--text-2); }
    .progress-track {
      width: 100%;
      height: 3px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.08);
      overflow: hidden;
    }
    .progress-fill {
      height: 100%;
      width: 0%;
      background: var(--text);
      transition: width .14s linear;
    }
    .progress-fill.done { background: var(--emerald); }
    .progress-fill.relay { background: var(--violet); }
    .progress-fill.error { background: var(--rose); }
    .progress-fill.stalled { background: var(--amber); }
    .notice-bar {
      font-size: 12px;
      padding: 7px 10px;
      border-radius: 8px;
      line-height: 1.45;
    }
    .notice-bar.error { color: #fecdd3; background: rgba(251, 113, 133, 0.1); border: 1px solid rgba(251, 113, 133, 0.24); }
    .notice-bar.warn { color: #fde68a; background: rgba(251, 191, 36, 0.1); border: 1px solid rgba(251, 191, 36, 0.24); }
    .text-preview {
      background: rgba(0, 0, 0, 0.32);
      border: 1px solid var(--hairline);
      border-radius: 10px;
      padding: 10px 12px;
      font-size: 13px;
      color: #e4e4e7;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 220px;
      overflow-y: auto;
      line-height: 1.55;
    }
    .inline-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

    /* Minimal Footer */
    .footer {
      margin-top: auto;
      padding-top: 16px;
      border-top: 1px solid rgba(255, 255, 255, 0.05);
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
      font-size: 11.5px;
      color: var(--text-3);
    }
    .kbd {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      padding: 1px 5px;
      border-radius: 5px;
      border: 1px solid var(--hairline);
      background: rgba(255, 255, 255, 0.04);
      color: var(--text-2);
    }

    /* Modals */
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.72);
      backdrop-filter: blur(8px);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 16px;
      z-index: 60;
    }
    .modal-backdrop.show { display: flex; }
    .modal {
      width: 100%;
      max-width: 440px;
      background: #121215;
      border: 1px solid var(--hairline-hover);
      box-shadow: 0 28px 70px rgba(0, 0, 0, 0.65);
      border-radius: 18px;
      padding: 20px;
      display: flex;
      flex-direction: column;
      gap: 14px;
    }
    .modal h3 { font-size: 15px; font-weight: 600; letter-spacing: -0.01em; }
    .modal p { font-size: 13px; color: var(--text-2); line-height: 1.55; }
    .modal textarea, .modal input[type="text"] {
      width: 100%;
      background: rgba(255, 255, 255, 0.035);
      border: 1px solid var(--hairline);
      color: var(--text);
      border-radius: 12px;
      padding: 11px 13px;
      font-size: 14px;
      font-family: inherit;
      outline: none;
      transition: border-color .16s;
    }
    .modal textarea { min-height: 130px; resize: vertical; line-height: 1.55; }
    .modal textarea:focus, .modal input[type="text"]:focus { border-color: rgba(255, 255, 255, 0.35); }
    .modal-hint {
      font-size: 12px;
      color: var(--text-3);
      display: flex;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }
    .modal-foot { display: flex; justify-content: flex-end; gap: 8px; }

    /* Global Drag Overlay */
    .drop-overlay {
      position: fixed;
      inset: 16px;
      border-radius: 22px;
      border: 1.5px dashed rgba(255, 255, 255, 0.35);
      background: rgba(9, 9, 11, 0.88);
      backdrop-filter: blur(12px);
      display: none;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 12px;
      z-index: 80;
      pointer-events: none;
      text-align: center;
      padding: 24px;
    }
    .drop-overlay.show { display: flex; }

    /* Toast */
    .toast {
      position: fixed;
      bottom: 24px;
      left: 50%;
      transform: translate(-50%, 8px);
      background: #18181b;
      border: 1px solid var(--hairline-hover);
      color: var(--text);
      padding: 9px 16px;
      border-radius: 999px;
      font-size: 12.5px;
      max-width: 92vw;
      text-align: center;
      box-shadow: 0 16px 40px rgba(0, 0, 0, 0.6);
      opacity: 0;
      pointer-events: none;
      transition: opacity .2s ease, transform .2s ease;
      z-index: 95;
    }
    .toast.show { opacity: 1; transform: translate(-50%, 0); }
    .toast.error { background: #261015; border-color: rgba(251, 113, 133, 0.45); color: #fecdd3; }
    .toast.warn { background: #261c0a; border-color: rgba(251, 191, 36, 0.45); color: #fde68a; }
    .toast.success { background: #0b2219; border-color: rgba(52, 211, 153, 0.4); color: #a7f3d0; }

    @media (max-width: 560px) {
      .shell { padding: 14px 14px 32px; gap: 18px; }
      .peers-grid { grid-template-columns: 1fr; }
      .brand-pill { display: none; }
      .footer { justify-content: center; text-align: center; }
    }
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/></svg>
        </div>
        <span class="brand-name">Drop</span>
        <span class="brand-pill">P2P · E2EE</span>
      </div>

      <div class="nav-actions">
        <button id="roomBtn" class="pill-btn" type="button" title="切换房间">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/><line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/></svg>
          <span id="roomTag">大厅</span>
        </button>
        <button id="copyUrlBtn" class="icon-btn" type="button" title="复制当前链接">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>
        </button>
        <button id="soundBtn" class="icon-btn" type="button" title="开关提示音"></button>
        <button id="statusPill" class="pill-btn" type="button" title="点击重新连接">
          <span id="statusDot" class="status-dot"></span>
          <span id="statusText">连接中</span>
        </button>
      </div>
    </header>

    <div class="identity-row">
      <div class="identity-left">
        <div id="selfIcon" class="device-badge-icon"></div>
        <div class="name-edit-wrap">
          <input id="nameInput" class="self-name-input" maxlength="24" placeholder="本机名称" title="点击修改本机名称" />
          <span class="muted-sep">·</span>
          <span id="selfDeviceTag" class="self-sub">识别中</span>
        </div>
      </div>
      <div id="selfNetInfo" class="net-pill" title="本机信令出口">检测网络中...</div>
    </div>

    <main class="stage">
      <section>
        <div id="peersHeader" class="section-head" style="display:none;">
          <span class="section-label">在线设备</span>
          <span id="peerCount" class="self-sub">0 台</span>
        </div>
        <div id="peersContainer"></div>
      </section>

      <section id="transfersSection" class="transfers-wrap">
        <div class="section-head">
          <span class="section-label">传输记录</span>
          <div class="inline-actions">
            <button id="acceptAllBtn" class="btn btn-sm btn-success" type="button" style="display:none;">全部接收</button>
            <button id="clearDoneBtn" class="pill-btn" type="button" style="height:26px;font-size:11.5px;">清空已结束</button>
          </div>
        </div>
        <div id="transfersList" class="queue-list"></div>
      </section>
    </main>

    <footer class="footer">
      <span>拖拽文件至任意位置，或按 <span class="kbd">Ctrl</span>+<span class="kbd">V</span> 粘贴发送</span>
      <span>P2P 优先 · ECDH+AES256 端到端加密 · 零存储</span>
    </footer>
  </div>

  <div id="dropOverlay" class="drop-overlay">
    <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
    <div id="dropOverlayText" style="font-size:16px;font-weight:600;">松开以发送文件</div>
    <div style="font-size:12.5px;color:var(--text-3);">默认 P2P 直传 · 打洞失败可切 ≤50MB 加密应急中转</div>
  </div>

  <input id="filePicker" type="file" multiple hidden />

  <div id="textModal" class="modal-backdrop">
    <div class="modal">
      <h3 id="textModalTitle">发送文字</h3>
      <textarea id="textInput" placeholder="输入或粘贴链接、验证码、文本内容..."></textarea>
      <div class="modal-hint">
        <span id="textModeHint">模式检测中...</span>
        <span id="textCharCount">0 / 2000</span>
      </div>
      <div class="modal-foot">
        <button id="textCancelBtn" class="btn btn-sm" type="button">取消</button>
        <button id="textSendBtn" class="btn btn-sm btn-primary" type="button">发送</button>
      </div>
    </div>
  </div>

  <div id="roomModal" class="modal-backdrop">
    <div class="modal">
      <h3>切换房间</h3>
      <p>留空回到默认免配对大厅；输入自定义暗号可进入独立房间。</p>
      <input id="roomInput" type="text" maxlength="32" placeholder="例如：studio（留空回大厅）" />
      <div class="modal-foot">
        <button id="roomCancelBtn" class="btn btn-sm" type="button">取消</button>
        <button id="roomConfirmBtn" class="btn btn-sm btn-primary" type="button">进入</button>
      </div>
    </div>
  </div>

  <div id="peerPickModal" class="modal-backdrop">
    <div class="modal">
      <h3 id="peerPickTitle">选择接收设备</h3>
      <div id="peerPickList" class="queue-list"></div>
      <div class="modal-foot">
        <button id="peerPickCancelBtn" class="btn btn-sm" type="button">取消</button>
      </div>
    </div>
  </div>

  <div id="toast" class="toast"></div>

  <script>
    (() => {
      const ICONS = {
        phone: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="20" x="5" y="2" rx="2" ry="2"/><path d="M12 18h.01"/></svg>',
        desktop: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
        laptop: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M20 16V7a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v9m16 0H4m16 0 1.28 2.55a1 1 0 0 1-.9 1.45H3.62a1 1 0 0 1-.9-1.45L4 16"/></svg>',
        upload: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>',
        message: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>',
        info: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>',
        soundOn: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>',
        soundOff: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="22" y1="9" x2="16" y2="15"/><line x1="16" y1="9" x2="22" y2="15"/></svg>',
        radar: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20a8 8 0 1 0-8-8"/><path d="M12 16a4 4 0 1 0-4-4"/><circle cx="12" cy="12" r="1"/><path d="M12 2v2"/><path d="M22 12h-2"/></svg>',
        file: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/></svg>',
        lock: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
        copy: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>',
        download: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
        external: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
      };

      function getRtcConfig() {
        return {
          iceServers: [
            { urls: "stun:stun.cloudflare.com:3478" },
            { urls: "stun:stun.l.google.com:19302" },
            { urls: "stun:stun.l.google.com:5349" },
            { urls: "stun:stun.nextcloud.com:443" },
          ],
          iceCandidatePoolSize: 4,
        };
      }

      const READ_BLOCK_SIZE = 1024 * 1024;
      const CHUNK_SIZE = 16 * 1024;
      const RELAY_CHUNK_SIZE = 64 * 1024;
      const RELAY_WINDOW_CHUNKS = 12;
      const RELAY_ACK_EVERY = 6;
      const MAX_BUFFERED = 2 * 1024 * 1024;
      const LOW_BUFFERED = 512 * 1024;
      const P2P_CONNECT_TIMEOUT_MS = 15000;
      const OFFER_WAIT_TIMEOUT_MS = 60000;
      const STALL_WARN_MS = 12000;
      const STALL_FAIL_MS = 25000;
      const MAX_RELAY_TEXT_CHARS = 2000;
      const MAX_RELAY_FILE_BYTES = 50 * 1024 * 1024;
      const LARGE_FILE_WARN_BYTES = 500 * 1024 * 1024;
      const BASE_TITLE = "Drop";

      function getPersistentClientId() {
        let cid = localStorage.getItem("drop_client_id");
        if (!cid) {
          cid = (crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2) + Date.now().toString(36))
            .replace(/[^a-zA-Z0-9]/g, "")
            .slice(0, 16);
          localStorage.setItem("drop_client_id", cid);
        }
        return cid;
      }
      const CLIENT_ID = getPersistentClientId();

      const state = {
        ws: null,
        selfId: null,
        selfNet: null,
        selfKeyPair: null,
        selfPubJwk: null,
        sharedKeys: new Map(),
        expandedDiagPeers: new Set(),
        room: getRoomFromHash(),
        peers: new Map(),
        conns: new Map(),
        transfers: new Map(),
        outgoingFiles: new Map(),
        incomingFiles: new Map(),
        activeIncomingIdByPeer: new Map(),
        pendingRelayTexts: new Map(),
        targetPeerForFile: null,
        targetPeerForText: null,
        idleDisconnected: false,
        replacedDisconnected: false,
        reconnectTimer: null,
        pongWatchTimer: null,
        soundEnabled: localStorage.getItem("drop_sound") !== "0",
        wakeLock: null,
        dragDepth: 0,
      };

      const el = {
        statusPill: document.getElementById("statusPill"),
        statusDot: document.getElementById("statusDot"),
        statusText: document.getElementById("statusText"),
        soundBtn: document.getElementById("soundBtn"),
        selfIcon: document.getElementById("selfIcon"),
        nameInput: document.getElementById("nameInput"),
        selfDeviceTag: document.getElementById("selfDeviceTag"),
        selfNetInfo: document.getElementById("selfNetInfo"),
        roomTag: document.getElementById("roomTag"),
        roomBtn: document.getElementById("roomBtn"),
        copyUrlBtn: document.getElementById("copyUrlBtn"),
        peersHeader: document.getElementById("peersHeader"),
        peerCount: document.getElementById("peerCount"),
        peersContainer: document.getElementById("peersContainer"),
        transfersSection: document.getElementById("transfersSection"),
        transfersList: document.getElementById("transfersList"),
        acceptAllBtn: document.getElementById("acceptAllBtn"),
        clearDoneBtn: document.getElementById("clearDoneBtn"),
        dropOverlay: document.getElementById("dropOverlay"),
        dropOverlayText: document.getElementById("dropOverlayText"),
        filePicker: document.getElementById("filePicker"),
        textModal: document.getElementById("textModal"),
        textModalTitle: document.getElementById("textModalTitle"),
        textInput: document.getElementById("textInput"),
        textModeHint: document.getElementById("textModeHint"),
        textCharCount: document.getElementById("textCharCount"),
        textCancelBtn: document.getElementById("textCancelBtn"),
        textSendBtn: document.getElementById("textSendBtn"),
        roomModal: document.getElementById("roomModal"),
        roomInput: document.getElementById("roomInput"),
        roomCancelBtn: document.getElementById("roomCancelBtn"),
        roomConfirmBtn: document.getElementById("roomConfirmBtn"),
        peerPickModal: document.getElementById("peerPickModal"),
        peerPickTitle: document.getElementById("peerPickTitle"),
        peerPickList: document.getElementById("peerPickList"),
        peerPickCancelBtn: document.getElementById("peerPickCancelBtn"),
        toast: document.getElementById("toast"),
      };

      // --- E2EE Helpers (ECDH P-256 + AES-256-GCM) ---
      function bytesToBase64(bytes) {
        let bin = "";
        const chunk = 0x8000;
        for (let i = 0; i < bytes.length; i += chunk) {
          bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
        }
        return btoa(bin);
      }

      function base64ToBytes(b64) {
        const bin = atob(b64);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
      }

      async function initE2EE() {
        if (!window.crypto?.subtle) return;
        try {
          const kp = await crypto.subtle.generateKey(
            { name: "ECDH", namedCurve: "P-256" },
            false,
            ["deriveKey"]
          );
          const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
          state.selfKeyPair = kp;
          state.selfPubJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
        } catch (err) {
          console.warn("E2EE init unavailable:", err);
        }
      }

      async function getSharedAesKey(peerId) {
        if (state.sharedKeys.has(peerId)) return state.sharedKeys.get(peerId);
        const peer = state.peers.get(peerId);
        if (!state.selfKeyPair || !peer?.pub || !window.crypto?.subtle) {
          throw new Error("端到端加密密钥未就绪（请确认双方使用 HTTPS）");
        }
        const remoteKey = await crypto.subtle.importKey(
          "jwk",
          peer.pub,
          { name: "ECDH", namedCurve: "P-256" },
          false,
          []
        );
        const aesKey = await crypto.subtle.deriveKey(
          { name: "ECDH", public: remoteKey },
          state.selfKeyPair.privateKey,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );
        state.sharedKeys.set(peerId, aesKey);
        return aesKey;
      }

      async function encryptBytesForPeer(peerId, plainBytes) {
        const key = await getSharedAesKey(peerId);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plainBytes);
        return { iv: bytesToBase64(iv), ct: bytesToBase64(new Uint8Array(ctBuf)) };
      }

      async function decryptBytesFromPeer(peerId, ivB64, ctB64) {
        const key = await getSharedAesKey(peerId);
        const iv = base64ToBytes(ivB64);
        const ct = base64ToBytes(ctB64);
        const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
        return new Uint8Array(plainBuf);
      }

      function getRoomFromHash() {
        const raw = (location.hash || "").replace(/^#/, "").toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 32);
        return raw || "lobby";
      }

      function detectDevice() {
        const ua = navigator.userAgent;
        let os = "Desktop";
        let iconKey = "laptop";
        if (/iPhone/i.test(ua)) { os = "iPhone"; iconKey = "phone"; }
        else if (/iPad/i.test(ua)) { os = "iPad"; iconKey = "phone"; }
        else if (/Android/i.test(ua)) { os = "Android"; iconKey = "phone"; }
        else if (/Windows/i.test(ua)) { os = "Windows"; iconKey = "desktop"; }
        else if (/Mac OS X/i.test(ua)) { os = "macOS"; iconKey = "laptop"; }
        else if (/Linux/i.test(ua)) { os = "Linux"; iconKey = "laptop"; }

        let browser = "Browser";
        if (/Edg\//i.test(ua)) browser = "Edge";
        else if (/Chrome\//i.test(ua)) browser = "Chrome";
        else if (/Safari\//i.test(ua) && !/Chrome/i.test(ua)) browser = "Safari";
        else if (/Firefox\//i.test(ua)) browser = "Firefox";
        return { os, browser, iconKey, label: os + " · " + browser };
      }

      function svgForDevice(dev) {
        if (!dev) return ICONS.laptop;
        if (/iPhone|iPad|Android/i.test(dev)) return ICONS.phone;
        if (/Windows/i.test(dev)) return ICONS.desktop;
        return ICONS.laptop;
      }

      const deviceInfo = detectDevice();
      el.selfIcon.innerHTML = ICONS[deviceInfo.iconKey];
      el.selfDeviceTag.textContent = deviceInfo.label;

      const savedName = localStorage.getItem("drop_device_name");
      const defaultName = savedName || (deviceInfo.os + "-" + Math.random().toString(36).slice(2, 5).toUpperCase());
      el.nameInput.value = defaultName;
      if (!savedName) localStorage.setItem("drop_device_name", defaultName);

      function updateSoundBtn() {
        el.soundBtn.innerHTML = state.soundEnabled ? ICONS.soundOn : ICONS.soundOff;
        el.soundBtn.title = state.soundEnabled ? "提示音已开（点击静音）" : "已静音（点击开启）";
      }
      updateSoundBtn();

      let audioCtx = null;
      function playTone(kind) {
        if (!state.soundEnabled) return;
        try {
          const Ctx = window.AudioContext || window.webkitAudioContext;
          if (!Ctx) return;
          if (!audioCtx) audioCtx = new Ctx();
          if (audioCtx.state === "suspended") audioCtx.resume();
          const now = audioCtx.currentTime;
          const seq = kind === "error"
            ? [[330, 0, 0.13], [220, 0.15, 0.2]]
            : kind === "done"
              ? [[523, 0, 0.09], [659, 0.1, 0.1], [784, 0.21, 0.14]]
              : [[587, 0, 0.09], [784, 0.1, 0.11]];
          for (const [freq, delay, dur] of seq) {
            const osc = audioCtx.createOscillator();
            const gain = audioCtx.createGain();
            osc.type = kind === "error" ? "triangle" : "sine";
            osc.frequency.setValueAtTime(freq, now + delay);
            gain.gain.setValueAtTime(0.001, now + delay);
            gain.gain.exponentialRampToValueAtTime(0.06, now + delay + 0.02);
            gain.gain.exponentialRampToValueAtTime(0.001, now + delay + dur);
            osc.connect(gain);
            gain.connect(audioCtx.destination);
            osc.start(now + delay);
            osc.stop(now + delay + dur + 0.02);
          }
        } catch {}
      }

      function setPageAlertTitle(prefix) {
        if (document.hidden && prefix) {
          document.title = prefix + " · " + BASE_TITLE;
        }
      }

      async function syncWakeLock() {
        const hasActive = Array.from(state.transfers.values()).some((t) => t.status === "active" || t.status === "stalled");
        if (hasActive && !state.wakeLock && navigator.wakeLock?.request) {
          try {
            state.wakeLock = await navigator.wakeLock.request("screen");
            state.wakeLock.addEventListener("release", () => { state.wakeLock = null; });
          } catch {}
        } else if (!hasActive && state.wakeLock) {
          try { await state.wakeLock.release(); } catch {}
          state.wakeLock = null;
        }
      }

      function showToast(msg, level) {
        el.toast.textContent = msg;
        el.toast.className = "toast show" + (level ? " " + level : "");
        clearTimeout(showToast._t);
        const ms = level === "error" ? 4600 : level === "warn" ? 3600 : 2500;
        showToast._t = setTimeout(() => { el.toast.className = "toast"; }, ms);
      }

      function formatBytes(bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
        if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(2) + " MB";
        return (bytes / (1024 * 1024 * 1024)).toFixed(2) + " GB";
      }

      function formatEta(seconds) {
        if (!isFinite(seconds) || seconds < 0) return "";
        if (seconds < 60) return "剩 " + Math.max(1, Math.round(seconds)) + "s";
        const m = Math.floor(seconds / 60);
        const s = Math.round(seconds % 60);
        return "剩 " + m + "m" + (s < 10 ? "0" : "") + s + "s";
      }

      function escapeHtml(str) {
        return String(str).replace(/[&<>"']/g, (c) => ({
          "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
        })[c]);
      }

      const NON_URL_EXTS = new Set([
        "txt","pdf","doc","docx","xls","xlsx","ppt","pptx","csv","md",
        "jpg","jpeg","png","gif","webp","svg","bmp","ico","heic",
        "mp3","mp4","mov","avi","mkv","wav","flac",
        "zip","rar","7z","tar","gz","exe","msi","dmg","apk","ipa","iso","bin",
        "json","jsonc","yml","yaml","xml","html","htm","css","scss","jsx","tsx",
        "py","java","cpp","hpp","php","rb","ps1","bat","cmd","sql","db","sqlite",
        "log","ini","cfg","conf","toml","env","bak","tmp","dll","dylib","woff","woff2","ttf","otf"
      ]);

      function extractSafeUrl(text) {
        if (!text) return null;
        const trimmed = String(text).trim();

        // 1. Explicit http:// or https:// URL anywhere in text
        const explicit = trimmed.match(/https?:\/\/[^\s<>"'\u3000-\u303f\uff00-\uffef]+/i);
        if (explicit) {
          const clean = explicit[0].replace(/[.,;:!?)\]\}]+$/, "");
          try {
            const u = new URL(clean);
            if ((u.protocol === "http:" || u.protocol === "https:") && u.hostname) return u.href;
          } catch {}
        }

        // 2. Bare domain URL (with or without www., standalone or inside text; skip emails)
        const domainRe = /(?:^|[\s(（\[【"'，。；：、])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:\/[^\s<>"'\u3000-\u303f\uff00-\uffef]*)?)/gi;
        let dm;
        while ((dm = domainRe.exec(trimmed)) !== null) {
          const raw = dm[1].replace(/[.,;:!?)\]\}]+$/, "");
          const hostPart = raw.split(/[\/:?#]/)[0].toLowerCase();
          const tld = hostPart.slice(hostPart.lastIndexOf(".") + 1);
          const hasPortOrPath = raw.includes("/") || raw.includes(":");
          if (!hasPortOrPath && NON_URL_EXTS.has(tld)) continue;
          try {
            const u = new URL("https://" + raw);
            if (u.hostname && u.hostname.includes(".")) return u.href;
          } catch {}
        }

        // 3. Bare IPv4 address (with port/path, or standalone IP like 192.168.1.1)
        const ipRe = /(?:^|[\s(（\[【"'，。；：、])((?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:\/[^\s<>"'\u3000-\u303f\uff00-\uffef]*)?)/g;
        let im;
        while ((im = ipRe.exec(trimmed)) !== null) {
          const raw = im[1].replace(/[.,;:!?)\]\}]+$/, "");
          const ipOnly = raw.split(/[\/:?#]/)[0];
          const octets = ipOnly.split(".").map(Number);
          if (octets.some((n) => n < 0 || n > 255)) continue;
          const isStandalone = raw === trimmed;
          const hasPortOrPath = raw.includes("/") || raw.includes(":");
          if (!isStandalone && !hasPortOrPath) continue;
          try {
            const u = new URL("http://" + raw);
            if (u.hostname) return u.href;
          } catch {}
        }

        return null;
      }

      function setStatus(mode, text) {
        el.statusDot.className = "status-dot " + (mode === "online" ? "online" : mode === "offline" ? "offline" : "");
        el.statusText.textContent = text;
      }

      function updateRoomUI() {
        el.roomTag.textContent = state.room === "lobby" ? "大厅" : state.room;
      }

      function formatNetFull(net) {
        if (!net || !net.ip) return "未知出口";
        const loc = [net.country, net.city, net.org].filter(Boolean).join(" · ");
        return loc ? net.ip + " (" + loc + ")" : net.ip;
      }

      function isPrivateOrLanIp(ip) {
        if (!ip) return false;
        if (ip.endsWith(".local")) return true;
        if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("127.") || ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd")) return true;
        if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) return true;
        return false;
      }

      function isFakeOrTunIp(ip) {
        if (!ip) return false;
        return ip.startsWith("198.18.") || ip.startsWith("198.19.");
      }

      function renderSelfNet() {
        const net = state.selfNet;
        if (!net || !net.ip) {
          el.selfNetInfo.textContent = "出口未知";
          el.selfNetInfo.className = "net-pill";
          return;
        }
        const overseas = net.country && net.country !== "CN";
        const shortLoc = [net.country, net.city].filter(Boolean).join(" ");
        el.selfNetInfo.textContent = shortLoc ? (net.ip + " · " + shortLoc + (overseas ? " (代理)" : "")) : net.ip;
        el.selfNetInfo.title = "本机信令出口：" + formatNetFull(net);
        el.selfNetInfo.className = "net-pill" + (overseas ? " overseas" : "");
      }

      function wsSend(obj) {
        if (state.ws && state.ws.readyState === WebSocket.OPEN) {
          state.ws.send(JSON.stringify(obj));
          return true;
        }
        return false;
      }

      function failTransfer(transferId, reason, silent) {
        const t = state.transfers.get(transferId);
        if (!t || t.status === "done" || t.status === "error" || t.status === "rejected") return;
        t.status = "error";
        t.statusText = t.viaRelay ? "加密中转失败" : "P2P 失败";
        t.errorReason = reason;
        t.speed = "";
        t.eta = "";

        const inc = state.incomingFiles.get(transferId);
        if (inc) {
          inc.cancelled = true;
          inc.chunks = [];
          if (inc.chunkMap) inc.chunkMap.clear();
          state.incomingFiles.delete(transferId);
          if (state.activeIncomingIdByPeer.get(inc.peerId) === transferId) {
            state.activeIncomingIdByPeer.delete(inc.peerId);
          }
        }
        const out = state.outgoingFiles.get(transferId);
        if (out) {
          out.cancelled = true;
          if (out.ackWaiters) {
            for (const w of out.ackWaiters) w.reject(new Error(reason));
            out.ackWaiters = [];
          }
        }

        renderTransfers();
        syncWakeLock();
        if (!silent) {
          playTone("error");
          showToast("传输失败：" + t.name + "（" + reason + "）", "error");
          setPageAlertTitle("传输失败");
        }
      }

      function failAllPeerTransfers(peerId, reason, p2pOnly) {
        let failedCount = 0;
        for (const [id, t] of state.transfers.entries()) {
          if (t.peerId === peerId && (t.status === "active" || t.status === "stalled" || t.status === "waiting" || t.status === "pending")) {
            if (p2pOnly && t.viaRelay) continue;
            failTransfer(id, reason, true);
            failedCount++;
          }
        }
        if (failedCount > 0) {
          playTone("error");
          showToast(failedCount + " 项传输已中断：" + reason, "error");
          setPageAlertTitle("传输中断");
        }
      }

      function connectSignaling() {
        clearTimeout(state.reconnectTimer);
        clearTimeout(state.pongWatchTimer);
        state.idleDisconnected = false;
        state.replacedDisconnected = false;
        if (state.ws) {
          try { state.ws.onclose = null; state.ws.close(); } catch {}
          state.ws = null;
        }
        for (const peerId of Array.from(state.conns.keys())) {
          failAllPeerTransfers(peerId, "本机切换房间或重连", false);
          closePeerConnection(peerId);
        }
        state.peers.clear();
        state.sharedKeys.clear();
        renderPeers();
        updateRoomUI();
        setStatus("connecting", "连接中");

        const proto = location.protocol === "https:" ? "wss:" : "ws:";
        const params = new URLSearchParams({
          room: state.room,
          cid: CLIENT_ID,
          name: el.nameInput.value.trim() || defaultName,
          device: deviceInfo.label,
        });
        if (state.selfPubJwk) {
          params.set("pub", JSON.stringify(state.selfPubJwk));
        }
        const ws = new WebSocket(proto + "//" + location.host + "/ws?" + params.toString());
        state.ws = ws;

        ws.onopen = () => setStatus("online", "在线");

        ws.onmessage = (ev) => {
          if (ev.data === "pong") {
            clearTimeout(state.pongWatchTimer);
            return;
          }
          let msg;
          try { msg = JSON.parse(ev.data); } catch { return; }
          handleSignalingMessage(msg);
        };

        ws.onclose = (ev) => {
          clearTimeout(state.pongWatchTimer);
          for (const [, p] of state.pendingRelayTexts.entries()) {
            p.reject(new Error("信令连接断开"));
          }
          state.pendingRelayTexts.clear();
          if (ev.code === 4002 || state.replacedDisconnected) {
            state.replacedDisconnected = true;
            setStatus("offline", "已在别处打开");
            return;
          }
          if (ev.code === 4000 || state.idleDisconnected) {
            state.idleDisconnected = true;
            setStatus("offline", "已休眠 · 点此重连");
            return;
          }
          setStatus("offline", "重连中");
          state.reconnectTimer = setTimeout(() => {
            if (!document.hidden && !state.idleDisconnected && !state.replacedDisconnected) connectSignaling();
          }, 2500);
        };

        ws.onerror = () => setStatus("offline", "连接失败");
      }

      async function handleSignalingMessage(msg) {
        if (msg.type === "welcome") {
          state.selfId = msg.self.id;
          state.selfNet = msg.self.net || null;
          renderSelfNet();
          state.peers.clear();
          state.sharedKeys.clear();
          for (const p of msg.peers || []) {
            if (p.cid && p.cid === CLIENT_ID) continue;
            state.peers.set(p.id, { ...p, p2pState: "idle", p2pInfo: "就绪 · P2P 优先", p2pDetail: "", p2pWarn: "" });
          }
          renderPeers();
          return;
        }
        if (msg.type === "peer-joined" && msg.peer) {
          if (msg.peer.cid) {
            if (msg.peer.cid === CLIENT_ID) return;
            for (const [oldId, oldPeer] of Array.from(state.peers.entries())) {
              if (oldPeer.cid && oldPeer.cid === msg.peer.cid && oldId !== msg.peer.id) {
                state.peers.delete(oldId);
                state.sharedKeys.delete(oldId);
                closePeerConnection(oldId);
              }
            }
          }
          state.sharedKeys.delete(msg.peer.id);
          state.peers.set(msg.peer.id, { ...msg.peer, p2pState: "idle", p2pInfo: "就绪 · P2P 优先", p2pDetail: "", p2pWarn: "" });
          renderPeers();
          showToast(msg.peer.name + " 已上线");
          return;
        }
        if (msg.type === "peer-updated" && msg.peer) {
          const existing = state.peers.get(msg.peer.id);
          if (existing) {
            existing.name = msg.peer.name;
            existing.device = msg.peer.device;
            renderPeers();
          }
          return;
        }
        if (msg.type === "peer-left" && msg.id) {
          if (!state.peers.has(msg.id)) return;
          const leftPeer = state.peers.get(msg.id);
          failAllPeerTransfers(msg.id, (leftPeer ? leftPeer.name : "对方") + " 已离线或关闭页面", false);
          state.peers.delete(msg.id);
          state.sharedKeys.delete(msg.id);
          state.expandedDiagPeers.delete(msg.id);
          closePeerConnection(msg.id);
          renderPeers();
          return;
        }
        if (msg.type === "replaced") {
          state.replacedDisconnected = true;
          setStatus("offline", "已在别处打开");
          showToast("检测到本机在新标签页打开，当前旧页已暂停", "warn");
          return;
        }
        if (msg.type === "idle-timeout") {
          state.idleDisconnected = true;
          setStatus("offline", "已休眠 · 点此重连");
          showToast("空闲 15 分钟已休眠，点击右上角重连", "warn");
          return;
        }
        if (msg.type === "error") {
          showToast(msg.message || "发生错误", "error");
          return;
        }
        if (msg.type === "signal" && msg.from) {
          handleWebRTCSignal(msg.from, msg.signalType, msg.payload);
          return;
        }
        if (msg.type === "relay-text-ok" && msg.id) {
          const p = state.pendingRelayTexts.get(msg.id);
          if (p) {
            state.pendingRelayTexts.delete(msg.id);
            p.resolve();
          }
          return;
        }
        if (msg.type === "relay-error") {
          if (msg.id && state.pendingRelayTexts.has(msg.id)) {
            const p = state.pendingRelayTexts.get(msg.id);
            state.pendingRelayTexts.delete(msg.id);
            p.reject(new Error(msg.message || "中转失败"));
          } else if (msg.id && state.transfers.has(msg.id)) {
            failTransfer(msg.id, msg.message || "应急中转被拒或超限");
          } else {
            playTone("error");
            showToast(msg.message || "中转失败", "error");
          }
          return;
        }
        if (msg.type === "relay-text" && msg.from) {
          await handleIncomingRelayText(msg);
          return;
        }
        if (msg.type && msg.type.startsWith("relay-file-") && msg.from) {
          await handleIncomingRelayFileMsg(msg);
        }
      }

      // --- E2EE Relay Handlers ---
      async function handleIncomingRelayText(msg) {
        const peer = state.peers.get(msg.from);
        const peerName = peer ? peer.name : msg.from;
        try {
          const plainBytes = await decryptBytesFromPeer(msg.from, msg.iv, msg.ct);
          const text = new TextDecoder().decode(plainBytes);
          state.transfers.set(msg.id, {
            id: msg.id,
            kind: "text",
            direction: "in",
            viaRelay: true,
            peerId: msg.from,
            peerName,
            text,
            status: "done",
            statusText: "加密中转",
          });
          renderTransfers();
          playTone("notify");
          showToast("收到来自 " + peerName + " 的文字", "success");
          setPageAlertTitle("新文字");
        } catch {
          showToast("收到无法解密的中转文字（可能对方刚刷新）", "warn");
        }
      }

      async function handleIncomingRelayFileMsg(msg) {
        const peer = state.peers.get(msg.from);
        const peerName = peer ? peer.name : msg.from;

        if (msg.type === "relay-file-offer") {
          try {
            const plainBytes = await decryptBytesFromPeer(msg.from, msg.iv, msg.ct);
            const meta = JSON.parse(new TextDecoder().decode(plainBytes));
            state.incomingFiles.set(msg.id, {
              meta: { id: msg.id, name: String(meta.name || "file"), size: Number(msg.size || meta.size || 0), mime: String(meta.mime || "application/octet-stream") },
              peerId: msg.from,
              chunks: [],
              chunkMap: new Map(),
              relayChain: Promise.resolve(),
              received: 0,
              chunkCount: 0,
              maxSeq: -1,
              startTime: 0,
              lastProgressAt: Date.now(),
              accepted: false,
              cancelled: false,
              viaRelay: true,
            });
            state.transfers.set(msg.id, {
              id: msg.id,
              kind: "file",
              direction: "in",
              viaRelay: true,
              peerId: msg.from,
              peerName,
              name: String(meta.name || "file"),
              size: Number(msg.size || meta.size || 0),
              sent: 0,
              status: "pending",
              statusText: "加密中转 · 等待确认",
              errorReason: "",
              speed: "",
              eta: "",
              downloadUrl: null,
              createdAt: Date.now(),
              lastProgressAt: Date.now(),
            });
            renderTransfers();
            playTone("notify");
            showToast(peerName + " 发起加密中转：" + meta.name);
            setPageAlertTitle("新文件");
          } catch {
            showToast("无法解密应急中转请求", "error");
          }
          return;
        }

        if (msg.type === "relay-file-accept") { streamRelayFile(msg.id); return; }

        if (msg.type === "relay-file-reject") {
          const t = state.transfers.get(msg.id);
          if (t) {
            t.status = "rejected";
            t.statusText = "对方已拒绝";
            t.errorReason = "对方拒绝了接收该文件";
            renderTransfers();
            playTone("error");
            showToast(peerName + " 拒绝了文件：" + t.name, "error");
          }
          return;
        }

        if (msg.type === "relay-file-cancel") {
          failTransfer(msg.id, "对方取消了本次传输");
          return;
        }

        if (msg.type === "relay-file-ack") {
          const out = state.outgoingFiles.get(msg.id);
          if (out && typeof msg.ackSeq === "number") {
            out.ackSeq = Math.max(out.ackSeq || 0, msg.ackSeq);
            if (out.ackWaiters && out.ackWaiters.length) {
              const waiters = out.ackWaiters.splice(0);
              for (const w of waiters) w.resolve();
            }
          }
          return;
        }

        if (msg.type === "relay-file-chunk") {
          const inc = state.incomingFiles.get(msg.id);
          if (!inc || !inc.accepted || inc.cancelled || !inc.viaRelay) return;
          inc.relayChain = (inc.relayChain || Promise.resolve()).then(async () => {
            const t = state.transfers.get(msg.id);
            if (!inc || !t || !inc.accepted || inc.cancelled || !inc.viaRelay) return;
            try {
              if (!inc.startTime) inc.startTime = performance.now();
              const plainChunk = await decryptBytesFromPeer(msg.from, msg.iv, msg.ct);
              if (inc.cancelled) return;
              const seq = typeof msg.seq === "number" && msg.seq >= 0 ? msg.seq : inc.chunkCount;
              if (!inc.chunkMap) inc.chunkMap = new Map();
              if (!inc.chunkMap.has(seq)) {
                inc.chunkMap.set(seq, plainChunk);
                inc.received += plainChunk.byteLength;
                inc.chunkCount = inc.chunkMap.size;
                inc.maxSeq = Math.max(inc.maxSeq ?? -1, seq);
              }
              inc.lastProgressAt = Date.now();
              t.sent = inc.received;
              t.lastProgressAt = Date.now();
              if (t.status === "stalled") {
                t.status = "active";
                t.statusText = "加密中转接收中";
                t.errorReason = "";
              }
              if (inc.chunkCount % RELAY_ACK_EVERY === 0) {
                wsSend({ type: "relay-file-ack", to: msg.from, id: msg.id, ackSeq: inc.maxSeq });
              }
              const now = performance.now();
              if (!inc._lastUi || now - inc._lastUi > 150 || inc.received >= inc.meta.size) {
                const elapsedSec = Math.max((now - inc.startTime) / 1000, 0.05);
                const bps = inc.received / elapsedSec;
                t.speed = formatBytes(bps) + "/s";
                t.eta = bps > 0 && inc.received < inc.meta.size ? formatEta((inc.meta.size - inc.received) / bps) : "";
                inc._lastUi = now;
                renderTransfers();
              }
            } catch {
              failTransfer(msg.id, "加密中转分片解密失败");
            }
          });
          return;
        }

        if (msg.type === "relay-file-done") {
          const inc = state.incomingFiles.get(msg.id);
          if (!inc || inc.cancelled || !inc.viaRelay) return;
          inc.relayChain = (inc.relayChain || Promise.resolve()).then(async () => {
            const t = state.transfers.get(msg.id);
            if (!inc || !t || inc.cancelled || !inc.viaRelay) return;
            if (typeof msg.totalChunks === "number" && inc.chunkCount !== msg.totalChunks) {
              failTransfer(msg.id, "分片数量不完整（收到 " + inc.chunkCount + " / 预期 " + msg.totalChunks + "）");
              return;
            }
            if (inc.meta.size > 0 && inc.received !== inc.meta.size) {
              failTransfer(msg.id, "文件字节不完整（收到 " + formatBytes(inc.received) + " / 预期 " + formatBytes(inc.meta.size) + "）");
              return;
            }
            const orderedChunks = inc.chunkMap
              ? Array.from(inc.chunkMap.keys()).sort((a, b) => a - b).map((k) => inc.chunkMap.get(k))
              : inc.chunks;
            const totalSec = Math.max((performance.now() - (inc.startTime || performance.now())) / 1000, 0.05);
            const blob = new Blob(orderedChunks, { type: inc.meta.mime || "application/octet-stream" });
            const url = URL.createObjectURL(blob);
            t.downloadUrl = url;
            t.sent = inc.meta.size;
            t.status = "done";
            t.statusText = "加密中转完成 · " + formatBytes(inc.meta.size / totalSec) + "/s · " + totalSec.toFixed(1) + "s";
            t.errorReason = "";
            t.speed = "";
            t.eta = "";
            if (inc.chunkMap) inc.chunkMap.clear();
            inc.chunks = [];
            state.incomingFiles.delete(msg.id);
            renderTransfers();
            syncWakeLock();
            triggerDownload(url, inc.meta.name);
            playTone("done");
            showToast("已接收：" + inc.meta.name, "success");
            setPageAlertTitle("接收完成");
          });
        }
      }

      async function startEmergencyFileRelay(oldTransferId) {
        const oldItem = state.outgoingFiles.get(oldTransferId);
        if (!oldItem || !oldItem.file) {
          showToast("原文件已失效，请重新选择", "warn");
          return;
        }
        const file = oldItem.file;
        const peerId = oldItem.peerId;
        const peer = state.peers.get(peerId);
        if (!peer) {
          showToast("目标设备已离线", "error");
          return;
        }
        if (file.size > MAX_RELAY_FILE_BYTES) {
          showToast("超过 50 MB，不支持应急中转", "error");
          return;
        }
        if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
          showToast("信令未连接，请先重连", "error");
          return;
        }

        state.transfers.delete(oldTransferId);
        state.outgoingFiles.delete(oldTransferId);

        const id = "rf_" + Math.random().toString(36).slice(2, 10);
        try {
          const metaPlain = new TextEncoder().encode(JSON.stringify({
            name: file.name,
            size: file.size,
            mime: file.type || "application/octet-stream",
          }));
          const enc = await encryptBytesForPeer(peerId, metaPlain);

          state.outgoingFiles.set(id, { file, peerId, cancelled: false, viaRelay: true, ackSeq: -1, ackWaiters: [] });
          state.transfers.set(id, {
            id,
            kind: "file",
            direction: "out",
            viaRelay: true,
            peerId,
            peerName: peer.name,
            name: file.name,
            size: file.size,
            sent: 0,
            status: "waiting",
            statusText: "加密中转 · 等待对方确认",
            errorReason: "",
            speed: "",
            eta: "",
            createdAt: Date.now(),
            lastProgressAt: Date.now(),
          });
          renderTransfers();

          wsSend({ type: "relay-file-offer", to: peerId, id, size: file.size, iv: enc.iv, ct: enc.ct });
        } catch (err) {
          playTone("error");
          showToast("发起加密中转失败：" + (err.message || "加密异常"), "error");
        }
      }

      async function streamRelayFile(transferId) {
        const item = state.outgoingFiles.get(transferId);
        const t = state.transfers.get(transferId);
        if (!item || !t || item.cancelled || !item.viaRelay) return;

        const file = item.file;
        t.status = "active";
        t.statusText = "加密中转发送中";
        t.errorReason = "";
        t.lastProgressAt = Date.now();
        renderTransfers();
        syncWakeLock();

        const start = performance.now();
        let offset = 0;
        let seq = 0;
        let lastUiUpdate = 0;

        try {
          while (offset < file.size) {
            if (item.cancelled) throw new Error("传输已取消");
            if (!state.ws || state.ws.readyState !== WebSocket.OPEN) throw new Error("信令连接断开");

            while (seq - (item.ackSeq + 1) >= RELAY_WINDOW_CHUNKS) {
              if (item.cancelled) throw new Error("传输已取消");
              if (!state.ws || state.ws.readyState !== WebSocket.OPEN) throw new Error("信令连接断开");
              await new Promise((resolve, reject) => {
                const timer = setTimeout(resolve, 400);
                item.ackWaiters.push({
                  resolve: () => { clearTimeout(timer); resolve(); },
                  reject: (e) => { clearTimeout(timer); reject(e); },
                });
              });
            }
            if (item.cancelled) throw new Error("传输已取消");

            const slice = file.slice(offset, offset + RELAY_CHUNK_SIZE);
            const buf = await slice.arrayBuffer();
            const enc = await encryptBytesForPeer(item.peerId, new Uint8Array(buf));
            if (item.cancelled) throw new Error("传输已取消");

            while (state.ws && state.ws.readyState === WebSocket.OPEN && state.ws.bufferedAmount > MAX_BUFFERED && !item.cancelled) {
              await new Promise((r) => setTimeout(r, 30));
            }
            if (item.cancelled) throw new Error("传输已取消");

            wsSend({ type: "relay-file-chunk", to: item.peerId, id: transferId, seq, iv: enc.iv, ct: enc.ct });
            seq++;
            offset += buf.byteLength;
            t.sent = offset;
            t.lastProgressAt = Date.now();
            if (t.status === "stalled") {
              t.status = "active";
              t.statusText = "加密中转发送中";
              t.errorReason = "";
            }

            const now = performance.now();
            if (now - lastUiUpdate > 150 || offset >= file.size) {
              const elapsedSec = Math.max((now - start) / 1000, 0.05);
              const bps = offset / elapsedSec;
              t.speed = formatBytes(bps) + "/s";
              t.eta = bps > 0 && offset < file.size ? formatEta((file.size - offset) / bps) : "";
              lastUiUpdate = now;
              renderTransfers();
            }
          }

          if (item.cancelled) throw new Error("传输已取消");
          wsSend({ type: "relay-file-done", to: item.peerId, id: transferId, totalChunks: seq });
          const totalSec = Math.max((performance.now() - start) / 1000, 0.05);
          t.status = "done";
          t.statusText = "加密中转完成 · " + formatBytes(file.size / totalSec) + "/s · " + totalSec.toFixed(1) + "s";
          t.speed = "";
          t.eta = "";
          state.outgoingFiles.delete(transferId);
          renderTransfers();
          syncWakeLock();
          playTone("done");
          showToast("已发送：" + file.name, "success");
        } catch (err) {
          if (t.status !== "error") failTransfer(transferId, err.message || "加密中转中断");
        }
      }

      // --- WebRTC P2P Core ---
      function closePeerConnection(peerId) {
        const c = state.conns.get(peerId);
        if (!c) return;
        clearTimeout(c.connectTimer);
        clearInterval(c.statsTimer);
        try { c.dc && c.dc.close(); } catch {}
        try { c.pc && c.pc.close(); } catch {}
        for (const r of c.readyResolvers || []) r.reject(new Error("P2P 连接已关闭"));
        state.conns.delete(peerId);
      }

      function setPeerP2PState(peerId, p2pState, p2pInfo, p2pDetail, p2pWarn) {
        const p = state.peers.get(peerId);
        if (!p) return;
        p.p2pState = p2pState;
        p.p2pInfo = p2pInfo;
        if (p2pDetail !== undefined) p.p2pDetail = p2pDetail;
        if (p2pWarn !== undefined) p.p2pWarn = p2pWarn;
        renderPeers();
      }

      function getOrCreateConn(peerId, initiator) {
        let c = state.conns.get(peerId);
        if (c && c.pc && c.pc.connectionState !== "failed" && c.pc.connectionState !== "closed") return c;
        closePeerConnection(peerId);

        const pc = new RTCPeerConnection(getRtcConfig());
        c = {
          pc,
          dc: null,
          makingOffer: false,
          ignoreOffer: false,
          polite: state.selfId ? state.selfId < peerId : true,
          readyResolvers: [],
          connectTimer: null,
          statsTimer: null,
          sendQueue: [],
          sending: false,
        };
        state.conns.set(peerId, c);
        setPeerP2PState(peerId, "trying", "正在打洞建立 P2P...", "", "");

        c.connectTimer = setTimeout(() => {
          if (!c.dc || c.dc.readyState !== "open") {
            failPeerConnection(peerId, "P2P 打洞超时（≤50MB 文件可点应急加密中转）");
          }
        }, P2P_CONNECT_TIMEOUT_MS);

        pc.onicecandidate = ({ candidate }) => {
          if (candidate) {
            wsSend({
              type: "signal",
              to: peerId,
              signalType: "candidate",
              payload: candidate.toJSON ? candidate.toJSON() : candidate,
            });
          }
        };

        pc.onnegotiationneeded = async () => {
          try {
            c.makingOffer = true;
            await pc.setLocalDescription();
            wsSend({ type: "signal", to: peerId, signalType: "offer", payload: pc.localDescription });
          } catch (err) {
            console.error("negotiation error", err);
          } finally {
            c.makingOffer = false;
          }
        };

        pc.oniceconnectionstatechange = () => {
          const st = pc.iceConnectionState;
          if (st === "failed") {
            failPeerConnection(peerId, "P2P 打洞失败（NAT 不互通，≤50MB 文件可改用应急中转）");
          } else if (st === "disconnected") {
            setPeerP2PState(peerId, "trying", "P2P 网络波动...");
          }
        };

        pc.ondatachannel = (ev) => attachDataChannel(peerId, c, ev.channel);

        if (initiator) {
          const dc = pc.createDataChannel("drop", { ordered: true });
          attachDataChannel(peerId, c, dc);
        }

        return c;
      }

      function failPeerConnection(peerId, reason) {
        const c = state.conns.get(peerId);
        if (c) {
          clearTimeout(c.connectTimer);
          clearInterval(c.statsTimer);
          for (const r of c.readyResolvers) r.reject(new Error(reason));
          c.readyResolvers = [];
          try { c.pc.close(); } catch {}
          state.conns.delete(peerId);
        }
        failAllPeerTransfers(peerId, reason, true);
        setPeerP2PState(peerId, "fail", "P2P 未互通", "", reason);
        playTone("error");
        showToast(reason, "error");
      }

      function attachDataChannel(peerId, c, dc) {
        c.dc = dc;
        dc.binaryType = "arraybuffer";
        dc.bufferedAmountLowThreshold = LOW_BUFFERED;

        dc.onopen = async () => {
          clearTimeout(c.connectTimer);
          for (const r of c.readyResolvers) r.resolve(dc);
          c.readyResolvers = [];
          const refresh = async () => {
            if (!state.conns.has(peerId) || c.pc.connectionState === "closed") {
              clearInterval(c.statsTimer);
              return;
            }
            const diag = await inspectConnectionStats(peerId, c.pc);
            setPeerP2PState(peerId, diag.state, diag.summary, diag.detail, diag.warn);
          };
          await refresh();
          setTimeout(refresh, 600);
          setTimeout(refresh, 1600);
          clearInterval(c.statsTimer);
          c.statsTimer = setInterval(refresh, 3000);
        };

        dc.onclose = () => {
          clearInterval(c.statsTimer);
          failAllPeerTransfers(peerId, "P2P 通道意外断开（可能对方锁屏或切网络）", true);
          const p = state.peers.get(peerId);
          if (p && (p.p2pState === "ok" || p.p2pState === "warn")) {
            setPeerP2PState(peerId, "idle", "就绪 · P2P 优先", "", "");
          }
          state.conns.delete(peerId);
        };

        dc.onerror = () => failPeerConnection(peerId, "P2P 数据通道异常中断");

        dc.onmessage = (ev) => {
          if (typeof ev.data === "string") handleDataControl(peerId, ev.data);
          else handleDataBinary(peerId, ev.data);
        };
      }

      async function inspectConnectionStats(peerId, pc) {
        try {
          const stats = await pc.getStats();
          let activePair = null;

          stats.forEach((report) => {
            if (!activePair && report.type === "transport" && report.selectedCandidatePairId) {
              activePair = stats.get(report.selectedCandidatePairId) || null;
            }
          });
          if (!activePair) {
            stats.forEach((report) => {
              if (report.type === "candidate-pair" && (report.nominated || report.selected) && report.state === "succeeded") {
                activePair = report;
              }
            });
          }
          if (!activePair) {
            stats.forEach((report) => {
              if (report.type === "candidate-pair" && report.state === "succeeded") activePair = report;
            });
          }
          if (!activePair) return { state: "ok", summary: "P2P 已直连", detail: "", warn: "" };

          const local = stats.get(activePair.localCandidateId);
          const remote = stats.get(activePair.remoteCandidateId);
          const lIp = local?.address || local?.ip || "未知";
          const lPort = local?.port ? ":" + local.port : "";
          const lType = local?.candidateType || "unknown";
          const rIp = remote?.address || remote?.ip || "未知";
          const rPort = remote?.port ? ":" + remote.port : "";
          const rType = remote?.candidateType || "unknown";
          const proto = (local?.protocol || remote?.protocol || "udp").toUpperCase();
          const rttMs = activePair.currentRoundTripTime != null ? Math.round(activePair.currentRoundTripTime * 1000) : null;

          const isLan = (lType === "host" && rType === "host") || (isPrivateOrLanIp(lIp) && isPrivateOrLanIp(rIp));
          const isV6 = lIp.includes(":") || rIp.includes(":");
          const peer = state.peers.get(peerId);
          const selfIp = state.selfNet?.ip || "";
          const peerIp = peer?.net?.ip || "";

          const warnings = [];
          if (isFakeOrTunIp(lIp) || isFakeOrTunIp(rIp)) {
            warnings.push("命中 198.18.x.x（TUN 虚拟网卡），流量可能正经由代理转发");
          }
          const sameFamily = (a, b) => a && b && (a.includes(":") === b.includes(":"));
          if (!isLan && lType === "srflx" && selfIp && !isPrivateOrLanIp(lIp) && sameFamily(lIp, selfIp) && lIp !== selfIp) {
            warnings.push("本端 STUN IP (" + lIp + ") ≠ 信令出口 (" + selfIp + ")，疑似被代理绕路");
          }
          if (!isLan && rType === "srflx" && peerIp && !isPrivateOrLanIp(rIp) && sameFamily(rIp, peerIp) && rIp !== peerIp) {
            warnings.push("对端 STUN IP (" + rIp + ") ≠ 其信令出口 (" + peerIp + ")，对端疑似走代理");
          }
          if (!isLan && rttMs !== null && rttMs >= 90) {
            warnings.push("延迟偏高 (" + rttMs + "ms)，疑似绕路或跨网丢包");
          }
          if (state.selfNet?.country && state.selfNet.country !== "CN") {
            warnings.push("本机信令出口位于 " + state.selfNet.country);
          }
          if (peer?.net?.country && peer.net.country !== "CN") {
            warnings.push("对端信令出口位于 " + peer.net.country);
          }

          const mode = warnings.length > 0 ? "疑似走代理/TUN" : isLan ? "局域网直连" : "公网 P2P";
          const summary = [mode, isV6 ? "IPv6" : "IPv4", proto, rttMs !== null ? rttMs + "ms" : ""].filter(Boolean).join(" · ");
          const detail = "本端  " + lIp + lPort + " (" + lType + ")\n对端  " + rIp + rPort + " (" + rType + ")";
          return {
            state: warnings.length > 0 ? "warn" : "ok",
            summary,
            detail,
            warn: warnings.join("；"),
          };
        } catch {
          return { state: "ok", summary: "P2P 已直连", detail: "", warn: "" };
        }
      }

      async function handleWebRTCSignal(peerId, signalType, payload) {
        const c = getOrCreateConn(peerId, false);
        const pc = c.pc;
        try {
          if (signalType === "offer" || signalType === "answer") {
            const desc = new RTCSessionDescription(payload);
            const offerCollision = desc.type === "offer" && (c.makingOffer || pc.signalingState !== "stable");
            c.ignoreOffer = !c.polite && offerCollision;
            if (c.ignoreOffer) return;

            await pc.setRemoteDescription(desc);
            if (desc.type === "offer") {
              await pc.setLocalDescription();
              wsSend({ type: "signal", to: peerId, signalType: "answer", payload: pc.localDescription });
            }
          } else if (signalType === "candidate") {
            try {
              await pc.addIceCandidate(new RTCIceCandidate(payload));
            } catch (err) {
              if (!c.ignoreOffer) console.warn("ICE candidate error", err);
            }
          }
        } catch (err) {
          console.error("Signal handling error:", err);
        }
      }

      function ensureDataChannel(peerId) {
        const c = getOrCreateConn(peerId, true);
        if (c.dc && c.dc.readyState === "open") return Promise.resolve(c.dc);
        return new Promise((resolve, reject) => {
          c.readyResolvers.push({ resolve, reject });
        });
      }

      function waitForBufferLow(dc, item) {
        if (dc.bufferedAmount <= MAX_BUFFERED) return Promise.resolve();
        return new Promise((resolve, reject) => {
          const onLow = () => { cleanup(); resolve(); };
          const onClose = () => { cleanup(); reject(new Error("P2P 连接已断开")); };
          const timer = setInterval(() => {
            if (item.cancelled) { cleanup(); reject(new Error("已取消传输")); }
            else if (dc.readyState !== "open") { cleanup(); reject(new Error("P2P 连接已断开")); }
            else if (dc.bufferedAmount <= MAX_BUFFERED) { cleanup(); resolve(); }
          }, 25);
          function cleanup() {
            clearInterval(timer);
            dc.removeEventListener("bufferedamountlow", onLow);
            dc.removeEventListener("close", onClose);
          }
          dc.addEventListener("bufferedamountlow", onLow);
          dc.addEventListener("close", onClose);
        });
      }

      async function sendFilesToPeer(peerId, fileList) {
        const files = Array.from(fileList || []);
        if (!files.length) return;
        const peer = state.peers.get(peerId);
        if (!peer) {
          showToast("目标设备已离线", "error");
          return;
        }
        const peerName = peer.name;

        const batchIds = [];
        for (const file of files) {
          if (file.size >= LARGE_FILE_WARN_BYTES) {
            showToast(file.name + " 超过 500MB，手机浏览器内存可能不足", "warn");
          }
          const id = "f_" + Math.random().toString(36).slice(2, 10);
          state.outgoingFiles.set(id, { file, peerId, cancelled: false, viaRelay: false });
          state.transfers.set(id, {
            id,
            kind: "file",
            direction: "out",
            viaRelay: false,
            peerId,
            peerName,
            name: file.name,
            size: file.size,
            sent: 0,
            status: "waiting",
            statusText: "正在建立 P2P 直连...",
            errorReason: "",
            speed: "",
            eta: "",
            createdAt: Date.now(),
            lastProgressAt: Date.now(),
          });
          batchIds.push(id);
        }
        renderTransfers();

        let dc;
        try {
          dc = await ensureDataChannel(peerId);
        } catch (err) {
          const reason = err.message || "P2P 打洞失败";
          for (const id of batchIds) failTransfer(id, reason, true);
          playTone("error");
          showToast("P2P 直连失败；≤50MB 文件可点击「应急加密中转」", "error");
          return;
        }

        for (const id of batchIds) {
          const item = state.outgoingFiles.get(id);
          const t = state.transfers.get(id);
          if (!item || !t || item.cancelled || t.status === "error") continue;
          t.statusText = "等待对方确认";
          t.createdAt = Date.now();
          dc.send(JSON.stringify({
            kind: "file-offer",
            id,
            name: item.file.name,
            size: item.file.size,
            mime: item.file.type || "application/octet-stream",
          }));
        }
        renderTransfers();
      }

      async function retryOutgoingFile(oldId) {
        const item = state.outgoingFiles.get(oldId);
        if (!item || !item.file) {
          showToast("原文件已失效，请重新选择", "warn");
          return;
        }
        if (!state.peers.has(item.peerId)) {
          showToast("目标设备不在线", "error");
          return;
        }
        state.transfers.delete(oldId);
        state.outgoingFiles.delete(oldId);
        renderTransfers();
        await sendFilesToPeer(item.peerId, [item.file]);
      }

      function cancelTransfer(transferId) {
        const t = state.transfers.get(transferId);
        if (!t) return;
        if (t.viaRelay) {
          wsSend({ type: "relay-file-cancel", to: t.peerId, id: transferId });
        } else {
          const c = state.conns.get(t.peerId);
          if (c && c.dc && c.dc.readyState === "open") {
            try { c.dc.send(JSON.stringify({ kind: "file-cancel", id: transferId })); } catch {}
          }
        }
        failTransfer(transferId, "已主动取消", true);
        showToast("已取消：" + t.name, "warn");
      }

      function enqueueAcceptedFile(transferId) {
        const item = state.outgoingFiles.get(transferId);
        if (!item || item.cancelled) return;
        const c = state.conns.get(item.peerId);
        if (!c) return;
        c.sendQueue.push(transferId);
        if (!c.sending) drainSendQueue(item.peerId);
      }

      async function drainSendQueue(peerId) {
        const c = state.conns.get(peerId);
        if (!c || c.sending) return;
        c.sending = true;
        try {
          while (c.sendQueue.length > 0) {
            const nextId = c.sendQueue.shift();
            await streamAcceptedFile(nextId);
          }
        } finally {
          c.sending = false;
        }
      }

      async function streamAcceptedFile(transferId) {
        const item = state.outgoingFiles.get(transferId);
        const t = state.transfers.get(transferId);
        if (!item || !t || item.cancelled) return;

        const c = state.conns.get(item.peerId);
        if (!c || !c.dc || c.dc.readyState !== "open") {
          failTransfer(transferId, "P2P 连接已断开");
          return;
        }
        const dc = c.dc;
        const file = item.file;
        t.status = "active";
        t.statusText = "P2P 直传中";
        t.errorReason = "";
        t.lastProgressAt = Date.now();
        renderTransfers();
        syncWakeLock();

        dc.send(JSON.stringify({ kind: "file-start", id: transferId }));

        const start = performance.now();
        let offset = 0;
        let lastUiUpdate = 0;

        try {
          while (offset < file.size) {
            if (item.cancelled) throw new Error("传输已取消");
            if (dc.readyState !== "open") throw new Error("P2P 连接中断");

            const blockEnd = Math.min(offset + READ_BLOCK_SIZE, file.size);
            const blockBuf = await file.slice(offset, blockEnd).arrayBuffer();
            const blockView = new Uint8Array(blockBuf);

            let pos = 0;
            while (pos < blockView.byteLength) {
              if (item.cancelled) throw new Error("传输已取消");
              if (dc.readyState !== "open") throw new Error("P2P 连接中断");
              if (dc.bufferedAmount > MAX_BUFFERED) {
                await waitForBufferLow(dc, item);
                if (item.cancelled) throw new Error("传输已取消");
              }

              const chunkEnd = Math.min(pos + CHUNK_SIZE, blockView.byteLength);
              dc.send(blockView.subarray(pos, chunkEnd));
              const chunkLen = chunkEnd - pos;
              pos = chunkEnd;
              offset += chunkLen;
              t.sent = offset;
              t.lastProgressAt = Date.now();
              if (t.status === "stalled") {
                t.status = "active";
                t.statusText = "P2P 直传中";
                t.errorReason = "";
              }

              const now = performance.now();
              if (now - lastUiUpdate > 150 || offset >= file.size) {
                const elapsedSec = Math.max((now - start) / 1000, 0.05);
                const bps = offset / elapsedSec;
                t.speed = formatBytes(bps) + "/s";
                t.eta = bps > 0 && offset < file.size ? formatEta((file.size - offset) / bps) : "";
                lastUiUpdate = now;
                renderTransfers();
              }
            }
          }
          if (item.cancelled) throw new Error("传输已取消");
          dc.send(JSON.stringify({ kind: "file-done", id: transferId }));
          const totalSec = Math.max((performance.now() - start) / 1000, 0.05);
          t.status = "done";
          t.statusText = "P2P 完成 · " + formatBytes(file.size / totalSec) + "/s · " + totalSec.toFixed(1) + "s";
          t.speed = "";
          t.eta = "";
          state.outgoingFiles.delete(transferId);
          renderTransfers();
          syncWakeLock();
          playTone("done");
          showToast("已发送：" + file.name, "success");
        } catch (err) {
          if (t.status !== "error") failTransfer(transferId, err.message || "发送中断");
        }
      }

      async function sendTextToPeer(peerId, text) {
        const clean = text.trim();
        if (!clean) return;
        const peer = state.peers.get(peerId);
        if (!peer) {
          showToast("目标设备已离线", "error");
          return;
        }
        const peerName = peer.name;
        const id = "t_" + Math.random().toString(36).slice(2, 10);

        const conn = state.conns.get(peerId);
        if (conn && conn.dc && conn.dc.readyState === "open") {
          conn.dc.send(JSON.stringify({ kind: "text", id, text: clean }));
          state.transfers.set(id, {
            id,
            kind: "text",
            direction: "out",
            viaRelay: false,
            peerId,
            peerName,
            text: clean,
            status: "done",
            statusText: "P2P 直传",
          });
          renderTransfers();
          playTone("done");
          showToast("已通过 P2P 发送文字", "success");
          return;
        }

        if (clean.length > MAX_RELAY_TEXT_CHARS) {
          playTone("error");
          showToast("加密中转文字最多 2000 字（当前 " + clean.length + " 字）", "error");
          return;
        }

        try {
          const enc = await encryptBytesForPeer(peerId, new TextEncoder().encode(clean));
          const ackPromise = new Promise((resolve, reject) => {
            const t = setTimeout(() => {
              state.pendingRelayTexts.delete(id);
              reject(new Error("中转发送超时"));
            }, 8000);
            state.pendingRelayTexts.set(id, {
              resolve: () => { clearTimeout(t); resolve(); },
              reject: (e) => { clearTimeout(t); reject(e); },
            });
          });
          if (!wsSend({ type: "relay-text", to: peerId, id, iv: enc.iv, ct: enc.ct })) {
            state.pendingRelayTexts.delete(id);
            throw new Error("信令未连接");
          }
          await ackPromise;
          state.transfers.set(id, {
            id,
            kind: "text",
            direction: "out",
            viaRelay: true,
            peerId,
            peerName,
            text: clean,
            status: "done",
            statusText: "加密中转",
          });
          renderTransfers();
          playTone("done");
          showToast("已加密送达", "success");
        } catch (err) {
          playTone("error");
          showToast("文字发送失败：" + (err.message || "中转异常"), "error");
        }
      }

      function handleDataControl(peerId, raw) {
        let msg;
        try { msg = JSON.parse(raw); } catch { return; }
        const peer = state.peers.get(peerId);
        const peerName = peer ? peer.name : peerId;

        if (msg.kind === "text") {
          state.transfers.set(msg.id, {
            id: msg.id,
            kind: "text",
            direction: "in",
            viaRelay: false,
            peerId,
            peerName,
            text: String(msg.text || ""),
            status: "done",
            statusText: "P2P 直传",
          });
          renderTransfers();
          playTone("notify");
          showToast("收到来自 " + peerName + " 的文字", "success");
          setPageAlertTitle("新文字");
          return;
        }

        if (msg.kind === "file-offer") {
          state.incomingFiles.set(msg.id, {
            meta: msg,
            peerId,
            chunks: [],
            received: 0,
            startTime: 0,
            lastProgressAt: Date.now(),
            accepted: false,
            cancelled: false,
            viaRelay: false,
          });
          state.transfers.set(msg.id, {
            id: msg.id,
            kind: "file",
            direction: "in",
            viaRelay: false,
            peerId,
            peerName,
            name: msg.name,
            size: msg.size,
            sent: 0,
            status: "pending",
            statusText: "P2P · 等待确认",
            errorReason: msg.size >= LARGE_FILE_WARN_BYTES ? "文件超过 500MB，手机浏览器内存可能不足" : "",
            speed: "",
            eta: "",
            downloadUrl: null,
            createdAt: Date.now(),
            lastProgressAt: Date.now(),
          });
          renderTransfers();
          playTone("notify");
          showToast(peerName + " 发来文件：" + msg.name);
          setPageAlertTitle("新文件");
          return;
        }

        if (msg.kind === "file-accept") { enqueueAcceptedFile(msg.id); return; }

        if (msg.kind === "file-reject") {
          const t = state.transfers.get(msg.id);
          if (t) {
            t.status = "rejected";
            t.statusText = "对方已拒绝";
            t.errorReason = "对方拒绝了接收该文件";
            renderTransfers();
            playTone("error");
            showToast(peerName + " 拒绝了文件：" + t.name, "error");
          }
          return;
        }

        if (msg.kind === "file-cancel") {
          failTransfer(msg.id, "对方取消了本次传输");
          return;
        }

        if (msg.kind === "file-start") {
          const inc = state.incomingFiles.get(msg.id);
          if (inc && inc.accepted && !inc.cancelled) {
            inc.startTime = performance.now();
            inc.lastProgressAt = Date.now();
            state.activeIncomingIdByPeer.set(peerId, msg.id);
          }
          return;
        }

        if (msg.kind === "file-done") {
          const inc = state.incomingFiles.get(msg.id);
          const t = state.transfers.get(msg.id);
          if (state.activeIncomingIdByPeer.get(peerId) === msg.id) {
            state.activeIncomingIdByPeer.delete(peerId);
          }
          if (inc && t && !inc.cancelled) {
            if (inc.meta.size > 0 && inc.received !== inc.meta.size) {
              failTransfer(msg.id, "文件字节不完整（收到 " + formatBytes(inc.received) + " / 预期 " + formatBytes(inc.meta.size) + "）");
              return;
            }
            const totalSec = Math.max((performance.now() - (inc.startTime || performance.now())) / 1000, 0.05);
            const blob = new Blob(inc.chunks, { type: inc.meta.mime || "application/octet-stream" });
            const url = URL.createObjectURL(blob);
            t.downloadUrl = url;
            t.sent = inc.meta.size;
            t.status = "done";
            t.statusText = "P2P 完成 · " + formatBytes(inc.meta.size / totalSec) + "/s · " + totalSec.toFixed(1) + "s";
            t.errorReason = "";
            t.speed = "";
            t.eta = "";
            state.incomingFiles.delete(msg.id);
            renderTransfers();
            syncWakeLock();
            triggerDownload(url, inc.meta.name);
            playTone("done");
            showToast("已接收：" + inc.meta.name, "success");
            setPageAlertTitle("接收完成");
          }
        }
      }

      function handleDataBinary(peerId, arrayBuffer) {
        const activeId = state.activeIncomingIdByPeer.get(peerId);
        if (!activeId) return;
        const inc = state.incomingFiles.get(activeId);
        const t = state.transfers.get(activeId);
        if (!inc || !t || !inc.accepted || inc.cancelled) return;

        inc.chunks.push(arrayBuffer);
        inc.received += arrayBuffer.byteLength;
        inc.lastProgressAt = Date.now();
        t.sent = inc.received;
        t.lastProgressAt = Date.now();
        if (t.status === "stalled") {
          t.status = "active";
          t.statusText = "P2P 接收中";
          t.errorReason = "";
        }

        const now = performance.now();
        if (!inc._lastUi || now - inc._lastUi > 150 || inc.received >= inc.meta.size) {
          const elapsedSec = Math.max((now - (inc.startTime || now)) / 1000, 0.05);
          const bps = inc.received / elapsedSec;
          t.speed = formatBytes(bps) + "/s";
          t.eta = bps > 0 && inc.received < inc.meta.size ? formatEta((inc.meta.size - inc.received) / bps) : "";
          inc._lastUi = now;
          renderTransfers();
        }
      }

      function acceptIncomingFile(id) {
        const inc = state.incomingFiles.get(id);
        const t = state.transfers.get(id);
        if (!inc || !t) return;

        if (inc.viaRelay) {
          if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
            failTransfer(id, "信令已断开，无法接收");
            return;
          }
          inc.accepted = true;
          inc.lastProgressAt = Date.now();
          t.status = "active";
          t.statusText = "加密中转接收中";
          t.errorReason = "";
          t.lastProgressAt = Date.now();
          renderTransfers();
          syncWakeLock();
          wsSend({ type: "relay-file-accept", to: inc.peerId, id });
          return;
        }

        const c = state.conns.get(inc.peerId);
        if (!c || !c.dc || c.dc.readyState !== "open") {
          failTransfer(id, "P2P 已断开，无法接收");
          return;
        }
        inc.accepted = true;
        inc.lastProgressAt = Date.now();
        t.status = "active";
        t.statusText = "P2P 接收中";
        t.errorReason = "";
        t.lastProgressAt = Date.now();
        renderTransfers();
        syncWakeLock();
        c.dc.send(JSON.stringify({ kind: "file-accept", id }));
      }

      function rejectIncomingFile(id) {
        const inc = state.incomingFiles.get(id);
        const t = state.transfers.get(id);
        if (!inc || !t) return;
        if (inc.viaRelay) {
          wsSend({ type: "relay-file-reject", to: inc.peerId, id });
        } else {
          const c = state.conns.get(inc.peerId);
          if (c && c.dc && c.dc.readyState === "open") {
            c.dc.send(JSON.stringify({ kind: "file-reject", id }));
          }
        }
        inc.cancelled = true;
        inc.chunks = [];
        state.incomingFiles.delete(id);
        t.status = "rejected";
        t.statusText = "已拒绝";
        t.errorReason = "";
        renderTransfers();
      }

      function triggerDownload(url, filename) {
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
      }

      // Stall & offer timeout watchdog
      setInterval(() => {
        const now = Date.now();
        let changed = false;
        for (const [id, t] of state.transfers.entries()) {
          if (t.kind !== "file") continue;
          if (t.status === "waiting" && now - (t.createdAt || now) > OFFER_WAIT_TIMEOUT_MS) {
            failTransfer(id, "等待对方确认超时（60秒未响应）");
            continue;
          }
          if (t.status === "active" || t.status === "stalled") {
            const silentMs = now - (t.lastProgressAt || now);
            if (silentMs >= STALL_FAIL_MS) {
              failTransfer(id, "连续 25 秒无数据流动（可能对方锁屏、切后台或断流）");
            } else if (silentMs >= STALL_WARN_MS && t.status !== "stalled") {
              t.status = "stalled";
              t.statusText = "传输停滞 (" + Math.round(silentMs / 1000) + "s)";
              t.errorReason = "网络可能卡顿或对方已切后台，超过 25 秒将自动中止";
              changed = true;
              showToast(t.name + " 超过 12 秒无进度，疑似断流", "warn");
            }
          }
        }
        if (changed) renderTransfers();
      }, 2000);

      function dispatchActionWithPeerPick(title, onPickPeer) {
        const peers = Array.from(state.peers.values());
        if (peers.length === 0) {
          showToast("当前没有其他在线设备", "warn");
          return;
        }
        if (peers.length === 1) {
          onPickPeer(peers[0].id);
          return;
        }
        el.peerPickTitle.textContent = title;
        el.peerPickList.innerHTML = "";
        for (const p of peers) {
          const btn = document.createElement("button");
          btn.className = "btn";
          btn.style.justifyContent = "space-between";
          btn.innerHTML =
            '<span style="display:inline-flex;align-items:center;gap:8px;">' + svgForDevice(p.device) + " " + escapeHtml(p.name) + '</span>' +
            '<span class="self-sub">' + escapeHtml(p.device) + "</span>";
          btn.onclick = () => {
            el.peerPickModal.classList.remove("show");
            onPickPeer(p.id);
          };
          el.peerPickList.appendChild(btn);
        }
        el.peerPickModal.classList.add("show");
      }

      function updateTextModalHints() {
        const len = el.textInput.value.length;
        const c = state.conns.get(state.targetPeerForText);
        const p2pOpen = !!(c && c.dc && c.dc.readyState === "open");
        el.textModeHint.textContent = p2pOpen
          ? "P2P 已连通 · 将直接传输"
          : "端到端加密中转 · 毫秒必达";
        el.textCharCount.textContent = p2pOpen ? (len + " 字") : (len + " / " + MAX_RELAY_TEXT_CHARS);
        el.textCharCount.style.color = !p2pOpen && len > MAX_RELAY_TEXT_CHARS ? "var(--rose)" : "";
      }

      function renderPeers() {
        const peers = Array.from(state.peers.values());
        el.peerCount.textContent = peers.length + " 台";

        if (peers.length === 0) {
          el.peersHeader.style.display = "none";
          el.peersContainer.innerHTML =
            '<div class="empty-stage">' +
              '<div class="radar-rings"><div class="radar-core">' + ICONS.radar + '</div></div>' +
              '<div class="empty-title">等待其他设备加入' + (state.room === "lobby" ? "" : " #" + escapeHtml(state.room)) + '</div>' +
              '<div class="empty-desc">在另一台手机或电脑打开 <code>' + escapeHtml(location.host + (location.hash || "")) + '</code>，免登录自动发现</div>' +
              '<button id="emptyCopyBtn" class="pill-btn" type="button">' + ICONS.copy + ' 复制页面链接</button>' +
            '</div>';
          const copyBtn = document.getElementById("emptyCopyBtn");
          if (copyBtn) copyBtn.onclick = () => el.copyUrlBtn.click();
          return;
        }

        el.peersHeader.style.display = "flex";
        const grid = document.createElement("div");
        grid.className = "peers-grid";

        for (const p of peers) {
          const card = document.createElement("div");
          card.className = "peer-card";
          const linkCls = p.p2pState === "ok" ? "ok" : p.p2pState === "warn" ? "warn" : p.p2pState === "trying" ? "trying" : p.p2pState === "fail" ? "fail" : "";
          const isOpen = state.expandedDiagPeers.has(p.id);
          const peerNetLine = p.net && p.net.ip ? "对端出口  " + formatNetFull(p.net) : "";
          const hasDiag = Boolean(peerNetLine || p.p2pDetail || p.p2pWarn);

          card.innerHTML =
            '<div class="peer-top">' +
              '<div class="peer-avatar">' + svgForDevice(p.device) + '</div>' +
              '<div class="peer-meta">' +
                '<div class="peer-name">' + escapeHtml(p.name) + '</div>' +
                '<div class="peer-device">' + escapeHtml(p.device) + '</div>' +
              '</div>' +
            '</div>' +
            '<div class="link-row ' + linkCls + '"' + (hasDiag ? ' data-act="diag" style="cursor:pointer;" title="点击展开或收起 IP 与连接路径详情"' : '') + '>' +
              '<div class="link-left">' +
                '<span class="mini-dot"></span>' +
                '<span class="link-text">' + escapeHtml(p.p2pInfo || "就绪 · P2P 优先") + '</span>' +
              '</div>' +
              (hasDiag ? '<span class="diag-toggle" aria-hidden="true">' + ICONS.info + '</span>' : '') +
            '</div>' +
            (hasDiag
              ? '<div class="diag-box ' + (isOpen ? "open" : "") + '">' +
                  (peerNetLine ? '<div>' + escapeHtml(peerNetLine) + '</div>' : '') +
                  (p.p2pDetail ? '<div class="diag-path">' + escapeHtml(p.p2pDetail) + '</div>' : '') +
                  (p.p2pWarn ? '<div class="diag-warn">' + escapeHtml(p.p2pWarn) + '</div>' : '') +
                '</div>'
              : '') +
            '<div class="peer-actions">' +
              '<button class="btn btn-primary" type="button" data-act="file">' + ICONS.upload + '<span>传文件</span></button>' +
              '<button class="btn" type="button" data-act="text">' + ICONS.message + '<span>发文字</span></button>' +
            '</div>';

          const diagBtn = card.querySelector('[data-act="diag"]');
          if (diagBtn) {
            diagBtn.onclick = () => {
              if (state.expandedDiagPeers.has(p.id)) state.expandedDiagPeers.delete(p.id);
              else state.expandedDiagPeers.add(p.id);
              renderPeers();
            };
          }
          card.querySelector('[data-act="file"]').onclick = () => {
            state.targetPeerForFile = p.id;
            el.filePicker.value = "";
            el.filePicker.click();
          };
          card.querySelector('[data-act="text"]').onclick = () => {
            state.targetPeerForText = p.id;
            el.textModalTitle.textContent = "发给 " + p.name;
            el.textInput.value = "";
            updateTextModalHints();
            el.textModal.classList.add("show");
            setTimeout(() => el.textInput.focus(), 50);
          };

          card.addEventListener("dragover", (e) => { e.preventDefault(); e.stopPropagation(); card.classList.add("dragover"); });
          card.addEventListener("dragleave", () => card.classList.remove("dragover"));
          card.addEventListener("drop", (e) => {
            e.preventDefault();
            e.stopPropagation();
            state.dragDepth = 0;
            el.dropOverlay.classList.remove("show");
            card.classList.remove("dragover");
            if (e.dataTransfer?.files?.length) sendFilesToPeer(p.id, e.dataTransfer.files);
          });

          grid.appendChild(card);
        }

        el.peersContainer.innerHTML = "";
        el.peersContainer.appendChild(grid);
      }

      function renderTransfers() {
        const list = Array.from(state.transfers.values()).reverse();
        const pendingIncoming = list.filter((t) => t.kind === "file" && t.direction === "in" && t.status === "pending");

        if (list.length === 0) {
          el.transfersSection.classList.remove("has-items");
          el.acceptAllBtn.style.display = "none";
          el.transfersList.innerHTML = "";
          return;
        }

        el.transfersSection.classList.add("has-items");
        if (pendingIncoming.length >= 2) {
          el.acceptAllBtn.style.display = "inline-flex";
          el.acceptAllBtn.textContent = "全部接收 (" + pendingIncoming.length + ")";
        } else {
          el.acceptAllBtn.style.display = "none";
        }

        el.transfersList.innerHTML = "";
        for (const t of list) {
          const item = document.createElement("div");
          item.className = "transfer-item status-" + t.status;
          const dirLabel = t.direction === "in" ? "来自 " + t.peerName : "发给 " + t.peerName;

          if (t.kind === "text") {
            const safeUrl = extractSafeUrl(t.text);
            item.innerHTML =
              '<div class="transfer-top">' +
                '<div class="transfer-title">' + (t.viaRelay ? ICONS.lock : ICONS.message) + '<span>' + escapeHtml(dirLabel) + '</span></div>' +
                '<div class="transfer-meta">' + escapeHtml(t.statusText) + '</div>' +
              '</div>' +
              '<div class="text-preview">' + escapeHtml(t.text) + '</div>' +
              '<div class="inline-actions">' +
                '<button class="btn btn-sm" type="button" data-copy="1">' + ICONS.copy + '<span>复制</span></button>' +
                (safeUrl ? '<a class="btn btn-sm btn-primary" href="' + escapeHtml(safeUrl) + '" target="_blank" rel="noopener noreferrer">' + ICONS.external + '<span>打开</span></a>' : '') +
              '</div>';
            item.querySelector('[data-copy="1"]').onclick = async () => {
              try {
                await navigator.clipboard.writeText(t.text);
                showToast("已复制", "success");
              } catch {
                showToast("请手动选中复制", "warn");
              }
            };
          } else {
            const pct = t.size > 0 ? Math.min(100, Math.round((t.sent / t.size) * 100)) : (t.status === "done" ? 100 : 0);
            const sizeText = (t.status === "active" || t.status === "stalled")
              ? pct + "% · " + formatBytes(t.sent) + " / " + formatBytes(t.size)
              : formatBytes(t.size);
            const metaParts = [dirLabel, t.statusText, t.speed, t.eta].filter(Boolean).join(" · ");
            const barCls = t.status === "error" || t.status === "rejected"
              ? "error"
              : t.status === "stalled"
                ? "stalled"
                : t.status === "done"
                  ? "done"
                  : t.viaRelay
                    ? "relay"
                    : "";
            const bannerHtml = t.errorReason
              ? '<div class="notice-bar ' + (t.status === "error" || t.status === "rejected" ? "error" : "warn") + '">' +
                  escapeHtml(t.errorReason) +
                '</div>'
              : "";

            item.innerHTML =
              '<div class="transfer-top">' +
                '<div class="transfer-title">' + (t.viaRelay ? ICONS.lock : ICONS.file) + '<span>' + escapeHtml(t.name) + '</span><span class="transfer-size">' + escapeHtml(sizeText) + '</span></div>' +
                '<div class="transfer-meta">' + escapeHtml(metaParts) + '</div>' +
              '</div>' +
              '<div class="progress-track"><div class="progress-fill ' + barCls + '" style="width:' + pct + '%"></div></div>' +
              bannerHtml +
              '<div class="inline-actions" data-slot="actions"></div>';

            const slot = item.querySelector('[data-slot="actions"]');
            if (t.direction === "in" && t.status === "pending") {
              const acceptBtn = document.createElement("button");
              acceptBtn.className = "btn btn-sm btn-primary";
              acceptBtn.textContent = t.viaRelay ? "接收加密文件" : "接收";
              acceptBtn.onclick = () => acceptIncomingFile(t.id);

              const rejectBtn = document.createElement("button");
              rejectBtn.className = "btn btn-sm";
              rejectBtn.textContent = "拒绝";
              rejectBtn.onclick = () => rejectIncomingFile(t.id);

              slot.append(acceptBtn, rejectBtn);
            } else if (t.status === "active" || t.status === "stalled" || t.status === "waiting") {
              const cancelBtn = document.createElement("button");
              cancelBtn.className = "btn btn-sm btn-danger";
              cancelBtn.textContent = "取消";
              cancelBtn.onclick = () => cancelTransfer(t.id);
              slot.append(cancelBtn);
            } else if (t.direction === "out" && (t.status === "error" || t.status === "rejected") && state.outgoingFiles.has(t.id)) {
              const retryBtn = document.createElement("button");
              retryBtn.className = "btn btn-sm btn-warn";
              retryBtn.textContent = "重试 P2P";
              retryBtn.onclick = () => retryOutgoingFile(t.id);
              slot.append(retryBtn);

              if (t.size <= MAX_RELAY_FILE_BYTES) {
                const relayBtn = document.createElement("button");
                relayBtn.className = "btn btn-sm btn-relay";
                relayBtn.innerHTML = ICONS.lock + "<span>应急加密中转 (≤50MB)</span>";
                relayBtn.onclick = () => startEmergencyFileRelay(t.id);
                slot.append(relayBtn);
              } else {
                const note = document.createElement("span");
                note.className = "self-sub";
                note.textContent = "超过 50MB，仅支持纯 P2P";
                slot.append(note);
              }
            } else if (t.direction === "in" && t.status === "done" && t.downloadUrl) {
              const saveLink = document.createElement("a");
              saveLink.className = "btn btn-sm btn-primary";
              saveLink.href = t.downloadUrl;
              saveLink.download = t.name;
              saveLink.innerHTML = ICONS.download + "<span>保存文件</span>";
              slot.append(saveLink);
            }
          }
          el.transfersList.appendChild(item);
        }
      }

      // UI Events
      el.soundBtn.onclick = () => {
        state.soundEnabled = !state.soundEnabled;
        localStorage.setItem("drop_sound", state.soundEnabled ? "1" : "0");
        updateSoundBtn();
        if (state.soundEnabled) playTone("notify");
      };

      el.acceptAllBtn.onclick = () => {
        for (const [id, t] of state.transfers.entries()) {
          if (t.kind === "file" && t.direction === "in" && t.status === "pending") {
            acceptIncomingFile(id);
          }
        }
      };

      el.filePicker.onchange = () => {
        if (state.targetPeerForFile && el.filePicker.files?.length) {
          sendFilesToPeer(state.targetPeerForFile, el.filePicker.files);
        }
      };

      el.nameInput.addEventListener("change", () => {
        const next = el.nameInput.value.trim().slice(0, 24) || defaultName;
        el.nameInput.value = next;
        localStorage.setItem("drop_device_name", next);
        wsSend({ type: "rename", name: next });
        showToast("已更新设备名称");
      });

      el.statusPill.onclick = () => connectSignaling();

      el.copyUrlBtn.onclick = async () => {
        try {
          await navigator.clipboard.writeText(location.href);
          showToast("链接已复制", "success");
        } catch {
          showToast("请手动复制地址栏链接", "warn");
        }
      };

      el.textInput.addEventListener("input", updateTextModalHints);
      el.textCancelBtn.onclick = () => el.textModal.classList.remove("show");
      el.textSendBtn.onclick = () => {
        const peerId = state.targetPeerForText;
        const text = el.textInput.value;
        el.textModal.classList.remove("show");
        if (peerId && text.trim()) sendTextToPeer(peerId, text);
      };
      el.textInput.addEventListener("keydown", (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter") el.textSendBtn.click();
      });

      el.roomBtn.onclick = () => {
        el.roomInput.value = state.room === "lobby" ? "" : state.room;
        el.roomModal.classList.add("show");
        setTimeout(() => el.roomInput.focus(), 50);
      };
      el.roomCancelBtn.onclick = () => el.roomModal.classList.remove("show");
      el.roomConfirmBtn.onclick = () => {
        const clean = el.roomInput.value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 32);
        el.roomModal.classList.remove("show");
        location.hash = clean ? "#" + clean : "";
      };
      el.roomInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") el.roomConfirmBtn.click();
      });

      el.peerPickCancelBtn.onclick = () => el.peerPickModal.classList.remove("show");

      // Close modals on backdrop click or Escape
      for (const backdrop of [el.textModal, el.roomModal, el.peerPickModal]) {
        backdrop.addEventListener("click", (e) => {
          if (e.target === backdrop) backdrop.classList.remove("show");
        });
      }
      window.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
          el.textModal.classList.remove("show");
          el.roomModal.classList.remove("show");
          el.peerPickModal.classList.remove("show");
        }
      });

      window.addEventListener("hashchange", () => {
        const next = getRoomFromHash();
        if (next !== state.room) {
          state.room = next;
          connectSignaling();
        }
      });

      el.clearDoneBtn.onclick = () => {
        for (const [id, t] of state.transfers.entries()) {
          if (t.status === "done" || t.status === "rejected" || t.status === "error") {
            if (t.downloadUrl) URL.revokeObjectURL(t.downloadUrl);
            state.transfers.delete(id);
            state.outgoingFiles.delete(id);
          }
        }
        renderTransfers();
      };

      document.addEventListener("visibilitychange", () => {
        if (!document.hidden) {
          document.title = BASE_TITLE;
          syncWakeLock();
          if (state.replacedDisconnected) return;
          if (!state.ws || state.ws.readyState === WebSocket.CLOSED) {
            connectSignaling();
          } else if (state.ws.readyState === WebSocket.OPEN) {
            clearTimeout(state.pongWatchTimer);
            try { state.ws.send("ping"); } catch { connectSignaling(); return; }
            state.pongWatchTimer = setTimeout(() => {
              if (!document.hidden && !state.idleDisconnected && !state.replacedDisconnected) {
                connectSignaling();
              }
            }, 3500);
          }
        }
      });

      window.addEventListener("paste", (e) => {
        const tag = (document.activeElement?.tagName || "").toUpperCase();
        if (tag === "INPUT" || tag === "TEXTAREA") return;
        const dt = e.clipboardData;
        if (!dt) return;
        const files = [];
        for (const item of dt.items || []) {
          if (item.kind === "file") {
            const f = item.getAsFile();
            if (f) files.push(f);
          }
        }
        if (files.length > 0) {
          e.preventDefault();
          dispatchActionWithPeerPick("选择接收设备", (peerId) => sendFilesToPeer(peerId, files));
          return;
        }
        const text = dt.getData("text/plain");
        if (text && text.trim()) {
          e.preventDefault();
          dispatchActionWithPeerPick("选择接收设备", (peerId) => sendTextToPeer(peerId, text));
        }
      });

      window.addEventListener("dragenter", (e) => {
        if (e.dataTransfer?.types?.includes("Files")) {
          e.preventDefault();
          state.dragDepth++;
          const peers = Array.from(state.peers.values());
          el.dropOverlayText.textContent = peers.length === 1
            ? "松开以发送给 " + peers[0].name
            : peers.length > 1
              ? "松开选择接收设备"
              : "当前暂无其他在线设备";
          el.dropOverlay.classList.add("show");
        }
      });
      window.addEventListener("dragover", (e) => e.preventDefault());
      window.addEventListener("dragleave", () => {
        state.dragDepth = Math.max(0, state.dragDepth - 1);
        if (state.dragDepth === 0) el.dropOverlay.classList.remove("show");
      });
      window.addEventListener("drop", (e) => {
        e.preventDefault();
        state.dragDepth = 0;
        el.dropOverlay.classList.remove("show");
        if (e.dataTransfer?.files?.length) {
          const dropped = Array.from(e.dataTransfer.files);
          dispatchActionWithPeerPick("选择接收设备", (peerId) => sendFilesToPeer(peerId, dropped));
        }
      });

      setInterval(() => {
        if (state.ws && state.ws.readyState === WebSocket.OPEN && !state.idleDisconnected) {
          try { state.ws.send("ping"); } catch {}
        }
      }, 45000);

      initE2EE().finally(() => connectSignaling());
    })();
  </script>
</body>
</html>`;
