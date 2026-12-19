'use strict';

const path = require('path');
const http = require('http');
const crypto = require('crypto');
const express = require('express');
const { Server } = require('socket.io');
const { StatsStore } = require('./stats');

const PORT = Number(process.env.PORT) || 3000;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '';
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '38000');
const STATS_TZ_OFFSET_HOURS = Number.isFinite(Number(process.env.STATS_TZ_OFFSET_HOURS))
  ? Number(process.env.STATS_TZ_OFFSET_HOURS)
  : 6; // Default: Asia/Dhaka (UTC+6)
const STATS_DATA_DIR = process.env.STATS_DATA_DIR || path.join(__dirname, 'data');

const SPARK_UNLOCK_MSGS = 3;      // Combined messages before Spark Reveal is allowed
const MAX_TEXT_LEN = 1500;
const MAX_HANDLE_LEN = 36;
const MIN_MSG_GAP_MS = 250;
const MSG_BURST_LIMIT = 20;
const MSG_BURST_WINDOW_MS = 10_000;
const REPORT_WINDOW_MS = 30 * 60 * 1000;    // 30 minutes
const REPORT_THRESHOLD = 3;                 // 3 unique reports -> temporary cooldown
const BAN_DURATION_MS = 15 * 60 * 1000;     // 15 minutes cooldown
const ALLOWED_EMOJIS = new Set(['❤️', '😂', '😮', '🔥', '🥺', '👍', '😢']);
const ALLOWED_REASONS = new Set(['Fake gender', 'Harassment / Spam', 'Creep / Inappropriate']);

// Admin auth & rate-limit settings
const ADMIN_COOKIE_NAME = 'nn_admin';
const ADMIN_SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const ADMIN_LOGIN_WINDOW_MS = 5 * 60 * 1000;      // 5 minutes
const ADMIN_MAX_FAILED_LOGINS = 8;
const ADMIN_PW_DIGEST = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest();

// Random per-boot salt so client hashes cannot be reversed or persisted across restarts
const HASH_SALT = crypto.randomBytes(16).toString('hex');

// Aggregate-only stats (zero chat messages, zero handles, zero raw IPs stored)
const stats = new StatsStore({
  dataDir: STATS_DATA_DIR,
  tzOffsetHours: STATS_TZ_OFFSET_HOURS
});

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

// Security headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// Serve frontend static assets from /public
app.use(express.static(path.join(__dirname, 'public')));

// In-memory zero-storage state
const queues = { male: [], female: [] };
const users = new Map();              // socketId -> { gender, roomId, clientHash, lastPartnerHash, msgTimes, lastMsgAt }
const rooms = new Map();              // roomId -> room state
const reports = new Map();            // targetClientHash -> Map(reporterHash -> timestamp)
const bans = new Map();               // clientHash -> banUntilTimestamp
const adminSessions = new Map();      // token -> expiryTimestamp
const adminLoginAttempts = new Map(); // clientHash -> { count, resetAt }

const server = http.createServer(app);
const io = new Server(server, {
  maxHttpBufferSize: 32_768, // 32 KB max WebSocket frame (text-only)
  pingInterval: 20_000,
  pingTimeout: 15_000,
  cors: ALLOWED_ORIGIN
    ? { origin: ALLOWED_ORIGIN.split(',').map((s) => s.trim()), methods: ['GET', 'POST'] }
    : undefined
});

// --- Helper functions ---
function hashRawIp(rawIp) {
  return crypto.createHash('sha256').update(HASH_SALT + ':' + rawIp).digest('hex');
}

function getClientHash(socket) {
  const fwd = socket.handshake.headers['x-forwarded-for'];
  const rawIp = typeof fwd === 'string' && fwd.length > 0
    ? fwd.split(',')[0].trim()
    : (socket.handshake.address || socket.id);
  return hashRawIp(rawIp);
}

function getHttpClientHash(req) {
  const fwd = req.headers['x-forwarded-for'];
  const rawIp = typeof fwd === 'string' && fwd.length > 0
    ? fwd.split(',')[0].trim()
    : (req.ip || (req.socket && req.socket.remoteAddress) || 'unknown');
  return hashRawIp(rawIp);
}

function getBanRemainingSec(clientHash) {
  const until = bans.get(clientHash);
  if (!until) return 0;
  const rem = Math.ceil((until - Date.now()) / 1000);
  if (rem <= 0) {
    bans.delete(clientHash);
    return 0;
  }
  return rem;
}

function getActiveCooldownCount() {
  const now = Date.now();
  let count = 0;
  for (const [h, until] of bans.entries()) {
    if (until <= now) bans.delete(h);
    else count += 1;
  }
  return count;
}

function parseCookies(header) {
  const out = {};
  if (typeof header !== 'string' || !header) return out;
  const parts = header.split(';');
  for (let i = 0; i < parts.length; i++) {
    const idx = parts[i].indexOf('=');
    if (idx === -1) continue;
    const key = parts[i].slice(0, idx).trim();
    const val = parts[i].slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch (_) {
      out[key] = val;
    }
  }
  return out;
}

function extractAdminToken(req) {
  const auth = req.headers['authorization'];
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  const cookies = parseCookies(req.headers['cookie']);
  return cookies[ADMIN_COOKIE_NAME] || '';
}

function isAdminAuthed(req) {
  const token = extractAdminToken(req);
  if (!token) return false;
  const exp = adminSessions.get(token);
  if (!exp) return false;
  if (exp <= Date.now()) {
    adminSessions.delete(token);
    return false;
  }
  return true;
}

function isHttpsRequest(req) {
  if (req.secure) return true;
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string') {
    return proto.split(',')[0].trim() === 'https';
  }
  return false;
}

function sanitizeText(str, maxLen) {
  if (typeof str !== 'string') return '';
  return str.replace(/\r\n/g, '\n').replace(/\u0000/g, '').trim().slice(0, maxLen);
}

function sanitizeHandle(str) {
  if (typeof str !== 'string') return '';
  return str.replace(/[<>"'`\u0000-\u001f]/g, '').trim().slice(0, MAX_HANDLE_LEN);
}

function getPartnerId(room, myId) {
  return room.a === myId ? room.b : room.a;
}

function broadcastOnline() {
  io.emit('onlineCount', { count: io.engine.clientsCount });
}

function removeFromQueues(socketId) {
  queues.male = queues.male.filter((id) => id !== socketId);
  queues.female = queues.female.filter((id) => id !== socketId);
}

function emitQueuePositions() {
  for (const g of ['male', 'female']) {
    const q = queues[g];
    const opp = g === 'male' ? 'female' : 'male';
    for (let i = 0; i < q.length; i++) {
      const sock = io.sockets.sockets.get(q[i]);
      if (sock) {
        sock.emit('queueUpdate', {
          position: i + 1,
          sameWaiting: q.length,
          oppositeWaiting: queues[opp].length
        });
      }
    }
  }
}

function tryMatch() {
  while (queues.male.length > 0 && queues.female.length > 0) {
    // Drop any disconnected IDs defensively
    const maleId = queues.male[0];
    const maleSock = io.sockets.sockets.get(maleId);
    const maleUser = users.get(maleId);
    if (!maleSock || !maleUser || maleUser.roomId) {
      queues.male.shift();
      continue;
    }

    // Prefer a female partner not immediately seen before if multiple are waiting
    let pickIdx = 0;
    if (queues.female.length > 1 && maleUser.lastPartnerHash) {
      const alt = queues.female.findIndex((fid) => {
        const fu = users.get(fid);
        return fu && fu.clientHash !== maleUser.lastPartnerHash;
      });
      if (alt !== -1) pickIdx = alt;
    }

    const femaleId = queues.female[pickIdx];
    const femaleSock = io.sockets.sockets.get(femaleId);
    const femaleUser = users.get(femaleId);
    if (!femaleSock || !femaleUser || femaleUser.roomId) {
      queues.female.splice(pickIdx, 1);
      continue;
    }

    queues.male.shift();
    queues.female.splice(pickIdx, 1);

    const roomId = 'room_' + crypto.randomUUID();
    const room = {
      id: roomId,
      a: maleId,
      b: femaleId,
      startedAt: Date.now(),
      totalMsgs: 0,
      reportedBy: new Set(),
      sparkConsent: { [maleId]: null, [femaleId]: null },
      sparkUnlocked: false
    };

    rooms.set(roomId, room);
    maleUser.roomId = roomId;
    femaleUser.roomId = roomId;
    maleUser.lastPartnerHash = femaleUser.clientHash;
    femaleUser.lastPartnerHash = maleUser.clientHash;

    stats.recordMatch();

    maleSock.join(roomId);
    femaleSock.join(roomId);

    maleSock.emit('matched', {
      partnerGender: 'female',
      sparkUnlockMsgs: SPARK_UNLOCK_MSGS
    });
    femaleSock.emit('matched', {
      partnerGender: 'male',
      sparkUnlockMsgs: SPARK_UNLOCK_MSGS
    });
  }
  emitQueuePositions();
}

function tearDownRoom(socketId, reasonForPartner) {
  const user = users.get(socketId);
  if (!user || !user.roomId) return null;

  const roomId = user.roomId;
  const room = rooms.get(roomId);
  user.roomId = null;

  const meSock = io.sockets.sockets.get(socketId);
  if (meSock) meSock.leave(roomId);

  if (!room) return null;

  const summary = {
    durationSec: Math.max(0, Math.floor((Date.now() - room.startedAt) / 1000)),
    totalMsgs: room.totalMsgs,
    sparkUnlocked: room.sparkUnlocked
  };

  stats.recordChatEnded(summary.durationSec);

  const partnerId = getPartnerId(room, socketId);
  const partnerUser = users.get(partnerId);
  if (partnerUser && partnerUser.roomId === roomId) {
    partnerUser.roomId = null;
  }

  const partnerSock = io.sockets.sockets.get(partnerId);
  if (partnerSock) {
    partnerSock.leave(roomId);
    partnerSock.emit('partnerLeft', { reason: reasonForPartner || 'left', summary });
  }

  // Zero-storage wipe: remove room completely from RAM
  rooms.delete(roomId);
  return summary;
}

function checkRateLimit(user) {
  const now = Date.now();
  if (now - user.lastMsgAt < MIN_MSG_GAP_MS) return false;
  user.msgTimes = user.msgTimes.filter((t) => now - t < MSG_BURST_WINDOW_MS);
  if (user.msgTimes.length >= MSG_BURST_LIMIT) return false;
  user.lastMsgAt = now;
  user.msgTimes.push(now);
  return true;
}

function recordReport(targetHash, reporterHash) {
  const now = Date.now();
  let map = reports.get(targetHash);
  if (!map) {
    map = new Map();
    reports.set(targetHash, map);
  }
  // Drop stale reports outside window
  for (const [k, ts] of map.entries()) {
    if (now - ts > REPORT_WINDOW_MS) map.delete(k);
  }
  map.set(reporterHash, now);

  if (map.size >= REPORT_THRESHOLD) {
    bans.set(targetHash, now + BAN_DURATION_MS);
    reports.delete(targetHash);
    return true;
  }
  return false;
}

// --- HTTP Routes ---
app.get('/health', (req, res) => {
  res.json({
    ok: true,
    online: io.engine.clientsCount,
    waiting: {
      male: queues.male.length,
      female: queues.female.length
    },
    activeRooms: rooms.size
  });
});

// Admin Dashboard HTML
app.get(['/admin', '/admin/', '/admin.html'], (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// Admin API middleware: disable caching
app.use('/api/admin', (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  next();
});

// Admin Login (rate-limited + timing-safe SHA-256 check)
app.post('/api/admin/login', express.json({ limit: '4kb' }), (req, res) => {
  const clientHash = getHttpClientHash(req);
  const now = Date.now();

  let rec = adminLoginAttempts.get(clientHash);
  if (rec && rec.resetAt <= now) {
    adminLoginAttempts.delete(clientHash);
    rec = null;
  }
  if (rec && rec.count >= ADMIN_MAX_FAILED_LOGINS) {
    const waitSec = Math.max(1, Math.ceil((rec.resetAt - now) / 1000));
    return res.status(429).json({
      ok: false,
      error: `অনেকবার ভুল পাসওয়ার্ড দেওয়া হয়েছে। ${waitSec} সেকেন্ড পর আবার চেষ্টা করো।`
    });
  }

  const password = req.body && typeof req.body.password === 'string' ? req.body.password : '';
  const inputDigest = crypto.createHash('sha256').update(password).digest();
  const ok = crypto.timingSafeEqual(inputDigest, ADMIN_PW_DIGEST);

  if (!ok) {
    if (!rec) {
      rec = { count: 1, resetAt: now + ADMIN_LOGIN_WINDOW_MS };
    } else {
      rec.count += 1;
    }
    adminLoginAttempts.set(clientHash, rec);
    return res.status(401).json({ ok: false, error: 'ভুল পাসওয়ার্ড। আবার চেষ্টা করো।' });
  }

  adminLoginAttempts.delete(clientHash);
  const token = crypto.randomBytes(24).toString('hex');
  adminSessions.set(token, now + ADMIN_SESSION_TTL_MS);

  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  const maxAge = Math.floor(ADMIN_SESSION_TTL_MS / 1000);
  res.setHeader(
    'Set-Cookie',
    `${ADMIN_COOKIE_NAME}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secureFlag}`
  );
  return res.json({ ok: true, token });
});

app.use('/api/admin', (err, req, res, next) => {
  if (err) {
    return res.status(400).json({ ok: false, error: 'Invalid request body.' });
  }
  next();
});

// Admin Logout
app.post('/api/admin/logout', (req, res) => {
  const token = extractAdminToken(req);
  if (token) adminSessions.delete(token);
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${ADMIN_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureFlag}`
  );
  return res.json({ ok: true });
});

// Admin Stats Endpoint
app.get('/api/admin/stats', (req, res) => {
  if (!isAdminAuthed(req)) {
    return res.status(401).json({ ok: false, error: 'লগইন প্রয়োজন।' });
  }

  const mem = process.memoryUsage();
  const snap = stats.getSnapshot();
  return res.json({
    ok: true,
    generatedAt: Date.now(),
    live: {
      online: io.engine.clientsCount,
      activeChats: rooms.size,
      waitingMale: queues.male.length,
      waitingFemale: queues.female.length,
      activeCooldowns: getActiveCooldownCount()
    },
    analytics: snap,
    server: {
      uptimeSec: Math.floor(process.uptime()),
      rssMb: Math.round(mem.rss / 1048576),
      heapUsedMb: Math.round(mem.heapUsed / 1048576),
      nodeVersion: process.version,
      storageEngine: snap.engine
    }
  });
});

// Fallback route to serve index.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// --- Socket.IO lifecycle ---
io.on('connection', (socket) => {
  const clientHash = getClientHash(socket);
  users.set(socket.id, {
    gender: null,
    roomId: null,
    clientHash,
    lastPartnerHash: null,
    msgTimes: [],
    lastMsgAt: 0
  });

  stats.observeOnline(io.engine.clientsCount);
  stats.recordVisit(clientHash);
  broadcastOnline();

  const initialBan = getBanRemainingSec(clientHash);
  if (initialBan > 0) {
    socket.emit('banned', { remainingSec: initialBan });
  }

  socket.on('joinQueue', (payload = {}) => {
    const user = users.get(socket.id);
    if (!user) return;

    const rem = getBanRemainingSec(user.clientHash);
    if (rem > 0) {
      socket.emit('banned', { remainingSec: rem });
      return;
    }

    const gender = payload.gender;
    if ((gender !== 'male' && gender !== 'female') || payload.ageConfirmed !== true) {
      socket.emit('appError', { message: 'Select Male/Female and confirm 18+ rules first.' });
      return;
    }

    if (user.roomId) {
      tearDownRoom(socket.id, 'skipped');
    }
    removeFromQueues(socket.id);

    user.gender = gender;
    queues[gender].push(socket.id);
    tryMatch();
  });

  socket.on('cancelQueue', () => {
    removeFromQueues(socket.id);
    emitQueuePositions();
  });

  socket.on('sendMessage', (payload = {}) => {
    const user = users.get(socket.id);
    if (!user || !user.roomId) return;
    const room = rooms.get(user.roomId);
    if (!room) return;

    if (!checkRateLimit(user)) {
      socket.emit('appError', { message: 'Slow down a bit — too many messages.' });
      return;
    }

    const text = sanitizeText(payload.text, MAX_TEXT_LEN);
    if (!text) return;

    const msgId = 'm_' + crypto.randomUUID().slice(0, 12);
    const ts = Date.now();
    room.totalMsgs += 1;
    stats.recordMessage();

    let replyTo = null;
    if (payload.replyTo && typeof payload.replyTo === 'object') {
      const rId = sanitizeText(String(payload.replyTo.id || ''), 40);
      const rPreview = sanitizeText(String(payload.replyTo.preview || ''), 80);
      const rSender = payload.replyTo.sender === 'me' ? 'them' : 'me'; // inverted for receiver
      if (rId && rPreview) {
        replyTo = { id: rId, sender: rSender, preview: rPreview };
      }
    }

    const partnerId = getPartnerId(room, socket.id);
    io.to(partnerId).emit('receiveMessage', {
      msgId,
      text,
      timestamp: ts,
      replyTo,
      totalMsgs: room.totalMsgs
    });

    socket.emit('messageAck', {
      clientMsgId: payload.clientMsgId || null,
      msgId,
      timestamp: ts,
      totalMsgs: room.totalMsgs
    });
  });

  socket.on('typing', (payload = {}) => {
    const user = users.get(socket.id);
    if (!user || !user.roomId) return;
    const room = rooms.get(user.roomId);
    if (!room) return;
    const partnerId = getPartnerId(room, socket.id);
    io.to(partnerId).emit('partnerTyping', { isTyping: Boolean(payload.isTyping) });
  });

  socket.on('toggleReaction', (payload = {}) => {
    const user = users.get(socket.id);
    if (!user || !user.roomId) return;
    const room = rooms.get(user.roomId);
    if (!room) return;
    const msgId = sanitizeText(String(payload.msgId || ''), 40);
    const emoji = String(payload.emoji || '');
    if (!msgId || (emoji !== '' && !ALLOWED_EMOJIS.has(emoji))) return;

    const partnerId = getPartnerId(room, socket.id);
    io.to(partnerId).emit('reactionUpdated', { msgId, emoji: emoji || null });
  });

  // --- Mutual Spark Reveal Flow (3 messages + both users agree) ---
  socket.on('sparkRequest', (payload = {}) => {
    const user = users.get(socket.id);
    if (!user || !user.roomId) return;
    const room = rooms.get(user.roomId);
    if (!room) return;

    if (room.sparkUnlocked) return;
    if (room.totalMsgs < SPARK_UNLOCK_MSGS) {
      socket.emit('appError', {
        message: `Exchange ${SPARK_UNLOCK_MSGS} messages first to unlock Spark Reveal.`
      });
      return;
    }

    const handle = sanitizeHandle(payload.handle);
    if (!handle) {
      socket.emit('appError', { message: 'Enter a nickname or handle to send a Spark.' });
      return;
    }

    const partnerId = getPartnerId(room, socket.id);
    room.sparkConsent[socket.id] = handle;

    if (room.sparkConsent[partnerId]) {
      const myHandle = room.sparkConsent[socket.id];
      const partnerHandle = room.sparkConsent[partnerId];
      room.sparkUnlocked = true;
      stats.recordSpark();
      // Clear handles from server memory immediately after reveal
      room.sparkConsent[room.a] = null;
      room.sparkConsent[room.b] = null;

      socket.emit('sparkUnlocked', { you: myHandle, partner: partnerHandle });
      io.to(partnerId).emit('sparkUnlocked', { you: partnerHandle, partner: myHandle });
    } else {
      socket.emit('sparkSent');
      io.to(partnerId).emit('sparkRequested');
    }
  });

  socket.on('sparkDecline', () => {
    const user = users.get(socket.id);
    if (!user || !user.roomId) return;
    const room = rooms.get(user.roomId);
    if (!room || room.sparkUnlocked) return;
    room.sparkConsent[room.a] = null;
    room.sparkConsent[room.b] = null;
    io.to(room.id).emit('sparkDeclined');
  });

  socket.on('skip', (payload = {}) => {
    const user = users.get(socket.id);
    if (!user) return;
    const summary = tearDownRoom(socket.id, 'skipped');
    socket.emit('sessionEnded', { summary });

    if (payload.requeue === true && (user.gender === 'male' || user.gender === 'female')) {
      const rem = getBanRemainingSec(user.clientHash);
      if (rem > 0) {
        socket.emit('banned', { remainingSec: rem });
        return;
      }
      removeFromQueues(socket.id);
      queues[user.gender].push(socket.id);
      tryMatch();
    }
  });

  socket.on('report', (payload = {}) => {
    const user = users.get(socket.id);
    if (!user || !user.roomId) return;
    const room = rooms.get(user.roomId);
    if (!room) return;

    const reason = ALLOWED_REASONS.has(payload.reason) ? payload.reason : 'Fake gender';
    const partnerId = getPartnerId(room, socket.id);
    const partnerUser = users.get(partnerId);

    if (partnerUser && !room.reportedBy.has(user.clientHash)) {
      room.reportedBy.add(user.clientHash);
      stats.recordReport(reason);
      const bannedNow = recordReport(partnerUser.clientHash, user.clientHash);
      if (bannedNow) {
        stats.recordBan();
        const pSock = io.sockets.sockets.get(partnerId);
        if (pSock) pSock.emit('banned', { remainingSec: Math.ceil(BAN_DURATION_MS / 1000) });
      }
    }

    tearDownRoom(socket.id, 'ended');
    socket.emit('reportDone', { reason });

    if (payload.requeue === true && (user.gender === 'male' || user.gender === 'female')) {
      removeFromQueues(socket.id);
      queues[user.gender].push(socket.id);
      tryMatch();
    }
  });

  socket.on('disconnect', () => {
    removeFromQueues(socket.id);
    tearDownRoom(socket.id, 'disconnected');
    users.delete(socket.id);
    emitQueuePositions();
    stats.observeOnline(io.engine.clientsCount);
    broadcastOnline();
  });
});

// Periodic cleanup of expired rate-limit/report/ban/admin-session entries in RAM
setInterval(() => {
  const now = Date.now();
  for (const [h, until] of bans.entries()) {
    if (until <= now) bans.delete(h);
  }
  for (const [h, map] of reports.entries()) {
    for (const [rep, ts] of map.entries()) {
      if (now - ts > REPORT_WINDOW_MS) map.delete(rep);
    }
    if (map.size === 0) reports.delete(h);
  }
  for (const [tok, exp] of adminSessions.entries()) {
    if (exp <= now) adminSessions.delete(tok);
  }
  for (const [h, rec] of adminLoginAttempts.entries()) {
    if (rec.resetAt <= now) adminLoginAttempts.delete(h);
  }
}, 5 * 60 * 1000).unref();

function shutdown(sig) {
  console.log(`\n[${sig}] Saving stats & shutting down cleanly...`);
  stats.close();
  io.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2500).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

server.listen(PORT, '0.0.0.0', () => {
  console.log(`NightNote real-time server running on http://localhost:${PORT}`);
  console.log(`Admin stats panel: http://localhost:${PORT}/admin (storage: ${stats.engine}, TZ: UTC+${STATS_TZ_OFFSET_HOURS})`);
});
