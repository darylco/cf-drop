# cf-drop

[English README](./README.md)

**零登录、零配对的纯 WebRTC P2P 文件与文字快传工具，内置端到端加密（ECDH P-256 + AES-256-GCM）文字及 ≤50MB 应急文件中转 —— 单文件即可免费部署在 Cloudflare Workers Free + SQLite Durable Objects 上。**

在两台设备（哪怕跨运营商 5G 与家庭宽带）上打开同一个网址，即刻互相发现，拖拽文件或粘贴截图/文字直接浏览器对浏览器传输；关闭网页，内存数据即刻清空。

## 核心特性

- **免登录、免配对**：打开即进入默认大厅，自动发现当前在线设备；网址后加 `#房间暗号` 即可秒切独立私密房间。
- **P2P 直传优先（WebRTC DataChannel）**：通过 STUN 打洞建立浏览器到浏览器的 `DTLS/SCTP` 加密直连通道（支持 IPv4 / IPv6），不消耗服务器流量。
- **端到端加密（E2EE）文字 & 应急小文件中转**：
  - **发文字**：P2P 已连通时走直传；未直连时自动走 `ECDH P-256 + AES-256-GCM` 端到端加密中转（单条 `≤ 2,000` 字，每分钟限 `30` 条/设备），毫秒必达。
  - **应急加密文件中转（`≤ 50 MB`）**：发文件默认永远先尝试纯 P2P；仅在 P2P 打洞失败/中断时提供一键「应急加密中转」按钮（单文件 `≤ 50 MB`，每设备每小时滚动限额 `100 MB`）。
  - 服务端全程只转发密文分片，连文件名、文件内容和聊天文字都无法解密，且**零落盘、零存储**。
- **极简曜石黑界面与日常体验**：
  - 单文件自包含响应式深色界面 + 线性 SVG 图标，支持整页拖拽、电脑端 `Ctrl+V` 直接粘贴截图/文件/文字、网址智能识别一键新标签打开（支持 `http(s)://`、裸域名与 IPv4）、提示音开关、传输防息屏（Wake Lock）。
  - 支持 P2P 路径与代理/TUN 绕路检测（默认折叠隐藏，点击设备状态栏可随时展开查看出口 IP 与候选对路径）。
  - 内置断流看门狗（12 秒停滞提醒 / 25 秒自动失败）、60 秒确认超时、双向取消与一键重试、批量「全部接收」。
- **内置安全与防刷护栏**：
  - 自动 `HTTP -> HTTPS` 301 重定向 + `Strict-Transport-Security` (HSTS)（本地 `localhost` 开发自动放行）。
  - 全局 `X-Robots-Tag: noindex, nofollow, noarchive` 与 `/robots.txt` 禁止搜索引擎收录。
  - WebSocket 握手强校验同源 `Origin` 与爬虫 `User-Agent`。
  - 持久化设备 ID 自动去重（解决手机切后台/切网重连出现重复设备卡片问题）。
  - 房间 15 分钟空闲自动休眠，不空耗免费额度。
- **完全适配 Cloudflare 免费版**：无需绑 R2、无需 KV、无需付费 TURN，零月租成本。

## 数据流与隐私逻辑

```text
浏览器 A  <====== WebRTC DataChannel (DTLS/SCTP 纯 P2P 直传) ======>  浏览器 B
   │                                                                      │
   └── WSS（信令握手 / ECDH 公钥交换 / E2EE 密文实时透传）──────────────────┘
                                 │
                  Cloudflare Worker + DropRoom DO
                 （无文件存储 · 纯内存透传 · 关页即焚）
```

- **服务端零文件存储**：不接 R2/KV，不写盘；Durable Object SQLite 仅记录各设备近 1 小时应急中转字节计数用于防刷限额。
- **关页即焚**：未传完的分片、文字记录、内存下载链接与本次会话 ECDH 私钥均只存在于浏览器标签页内存中，关闭或刷新页面立即销毁；浏览器 `localStorage` 仅保存设备昵称、去重 ID 和提示音开关。

## 一键部署

### 环境要求

- 一个免费的 [Cloudflare](https://dash.cloudflare.com/) 账号
- Node.js 18+

### 1. 克隆并部署

```bash
git clone https://github.com/coanda-zhong/cf-drop.git
cd cf-drop
npm install
npx wrangler login
npm run deploy
```

部署时 Wrangler 会自动创建 `cf-drop` Worker 并执行 `DropRoom` 的 `v1` SQLite Durable Object 迁移。

### 2. 绑定自定义域名（推荐）

编辑 `wrangler.jsonc`，将 `workers_dev` 设为 `false` 并取消 `routes` 注释填入你的域名：

```jsonc
  "workers_dev": false,
  "routes": [
    {
      "pattern": "drop.example.com",
      "custom_domain": true
    }
  ],
```

再次执行 `npm run deploy` 即可，Cloudflare 会自动签发 TLS 证书，Worker 会自动将 HTTP 301 跳转至 HTTPS。

### 本地调试

```bash
npm run dev
```

## 内置限额一览

| 限制项 | 默认值 | 说明 |
| --- | --- | --- |
| 单房间最大在线设备 | `8 台` | 防止公开大厅被刷爆 |
| 单条 WebRTC 信令上限 | `16 KB` | 防止超大信令帧占内存 |
| 加密文字中转 | `≤ 2,000 字`，`30 条/分钟/设备` | 验证码/链接即时必达 |
| 应急加密文件中转 | `≤ 50 MB / 文件`，`100 MB / 小时 / 设备` | 跨复杂 NAT 应急使用，符合 CF 免费规范 |
| 空闲自动休眠 | `15 分钟` | 省电并节省 Workers/DO 免费配额 |

以上常量均集中在 [src/worker.js](./src/worker.js) 顶部，可按需修改。

## 开源协议

[MIT License](./LICENSE) © 2026 Daryl
