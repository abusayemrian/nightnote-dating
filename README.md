# NightNote — Real-Time Anonymous 1-on-1 Dating

Zero-storage real-time anonymous dating chat powered by **Node.js**, **Express**, and **Socket.io** — with a password-protected **`/admin` Personal Stats Panel**.

## Included Features
- **Real online counter** & **strict M ↔ F matchmaking queue**
- **Text-only & zero message storage** (chat text, handles, and raw IPs are never stored)
- **Personal Stats Panel (`/admin`)**: live online/rooms/queues/cooldowns, today & all-time totals, 24-hour interactive bar chart, 30-day history table, report reason breakdown, and server status (default password: `38000`, overridable via `ADMIN_PASSWORD` env var)
- **3 themes** (`Notebook` default without left red margin line, `Midnight Spark`, `Rainy Glass`) + **Dark / Light** mode
- **Tap-to-react**, **Messenger-style swipe-to-reply**, **typing indicator**, **2-step Skip**, **Mutual Spark Reveal**, **Link Shield**, **Anonymous Report / Cooldown**, and **Vibe Card PNG export**

## 1. Run Locally
Requires **Node.js 18+**.
```bash
npm install
npm start
```
- Main chat: `http://localhost:3000`
- Personal stats panel: `http://localhost:3000/admin` (password: `38000`)

## 2. Deploy on Render.com
1. Push all files inside `nightnote-real/` (except `node_modules/` and `data/`) to GitHub.
2. Connect the repo on [render.com](https://render.com) (Blueprint uses `render.yaml`, or create a Web Service with `npm install` / `npm start` and Health Check `/health`).
3. Visit `https://your-service.onrender.com/admin` and log in with `ADMIN_PASSWORD` (change it anytime inside Render's **Environment** settings for stronger security).

> Note: Render Free tier does not provide a persistent disk, so JSON stats files in `data/` may reset on restart or sleep.
