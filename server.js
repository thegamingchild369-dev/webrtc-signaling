// Headless zero-dependency encrypted WebSocket + HTTPS long-polling relay server.
// All traffic (WS binary frames & HTTP fallback) uses ephemeral ECDH (P-256) + HKDF-SHA256 + AES-256-GCM
// with masked handshakes, randomized packet padding, and neutral endpoints.
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGIN || '*')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin5923';
const SUPERADMIN_PASSWORD = process.env.SUPERADMIN_PASSWORD || 'superadmin5923';
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_FRAME_BYTES = 16 * 1024 * 1024; // 16 MB limit (covers 8 MB files + Base64 overhead)
const MAX_HANDSHAKE_BYTES = 1024;
const MAX_COVER_CHARS = 120 * 1024;       // ~120 KB limit for compressed room cover image data URL
const HANDSHAKE_TIMEOUT_MS = 20000;       // 20s limit to complete WS ECDH handshake
const HEARTBEAT_MS = 25000;               // 25s heartbeat interval (tolerant of higher-latency proxies)
const MAX_MISSED_PINGS = 2;               // ~50s grace before closing idle WS sockets
const HTTP_POLL_HOLD_MS = 10000;          // 10s default long-poll hold (safe under strict proxy timeouts)
const HTTP_POLL_MAX_HOLD_MS = 15000;
const HTTP_BATCH_DELAY_MS = 20;           // Coalesce burst frames into one HTTP poll response
const HTTP_IDLE_TIMEOUT_MS = 65000;       // 65s idle timeout for HTTP polling clients
const HTTP_MAX_QUEUE_BYTES = 6 * 1024 * 1024;
const HTTP_HARD_QUEUE_BYTES = 16 * 1024 * 1024;
const WS_MAX_BACKPRESSURE_BYTES = 12 * 1024 * 1024;

// Optimized file streaming & anti-spam limits
const MAX_FILE_TRANSFER_BYTES = 256 * 1024 * 1024;    // 256 MB hidden safe cap per file
const MAX_DIRECT_FILE_PACKET_BYTES = 3 * 1024 * 1024; // Files > 2 MB use chunked streaming (kind=5)
const MAX_FILE_CHUNK_PACKET_BYTES = 1024 * 1024;      // 1 MB hard per-chunk cap so no frame spikes RAM
const FILE_CHUNK_START = 1;
const FILE_CHUNK_DATA = 2;
const FILE_CHUNK_END = 3;
const FILE_CHUNK_CANCEL = 4;

const CHAT_WINDOW_MS = 5000;
const CHAT_MAX_PER_WINDOW = 5;
const CHAT_MIN_INTERVAL_MS = 450;
const CHAT_DUP_WINDOW_MS = 12000;
const CHAT_MAX_DUPLICATES = 2;
const MTX_SIG = '\u2062';
const MTX_WINDOW_MS = 5000;
const MTX_MAX_PER_WINDOW = 25;
const FILE_START_WINDOW_MS = 20000;
const FILE_MAX_STARTS_PER_WINDOW = 4;
const FILE_CHUNK_WINDOW_MS = 1000;
const FILE_MAX_CHUNKS_PER_SEC = 80;
const JOIN_WINDOW_MS = 15000;
const JOIN_MAX_PER_WINDOW = 6;
const CREATE_ROOM_WINDOW_MS = 30000;
const CREATE_ROOM_MAX_PER_WINDOW = 3;
const SCREEN_TOGGLE_WINDOW_MS = 10000;
const SCREEN_MAX_TOGGLES_PER_WINDOW = 4;
const ADMIN_AUTH_WINDOW_MS = 60000;
const ADMIN_AUTH_MAX_FAILS = 5;
const JSON_FLOOD_WINDOW_MS = 5000;
const JSON_FLOOD_MAX_PER_WINDOW = 45;

// Encrypted inner envelope types (never visible in plaintext on the wire)
const INNER_JSON = 1;
const INNER_BINARY = 2;
const INNER_CHAFF = 3;
const INNER_BATCH = 4;

const KDF_INFO = Buffer.from('sync-v2-session', 'utf8');
const VERSION_FILE = path.join(__dirname, '.latest-version.json');

// ================= AUTO-TRACKED CLIENT VERSION =================
function normalizeVersion(raw) {
  if (typeof raw !== 'string' && typeof raw !== 'number') return null;
  const cleaned = String(raw).trim().replace(/^v/i, '');
  if (!cleaned || cleaned.length > 32) return null;
  if (!/^\d+(?:\.\d+){0,3}$/.test(cleaned)) return null;
  const parts = cleaned.split('.').map((p) => Number(p));
  if (parts.some((n) => !Number.isSafeInteger(n) || n < 0 || n > 99999999)) {
    return null;
  }
  return { raw: cleaned, parts };
}

function compareVersions(aRaw, bRaw) {
  const a = normalizeVersion(aRaw);
  const b = normalizeVersion(bRaw);
  if (!a || !b) return 0;
  const len = Math.max(a.parts.length, b.parts.length);
  for (let i = 0; i < len; i++) {
    const av = a.parts[i] || 0;
    const bv = b.parts[i] || 0;
    if (av > bv) return 1;
    if (av < bv) return -1;
  }
  return 0;
}

function loadSavedVersion() {
  try {
    if (!fs.existsSync(VERSION_FILE)) return null;
    const parsed = JSON.parse(fs.readFileSync(VERSION_FILE, 'utf8'));
    const norm = normalizeVersion(parsed && parsed.version);
    return norm ? norm.raw : null;
  } catch (e) {
    return null;
  }
}

function saveLatestVersion(versionStr) {
  try {
    fs.writeFileSync(
      VERSION_FILE,
      JSON.stringify({ version: versionStr, updatedAt: new Date().toISOString() }, null, 2),
      'utf8'
    );
  } catch (e) {
    // Ignore filesystem errors on ephemeral/read-only hosts; in-memory tracking still works
  }
}

let latestClientVersion = loadSavedVersion();

function pingConnectedClientsOfUpdate(sourceClient, prevVersion = null) {
  if (!latestClientVersion) return 0;
  let pinged = 0;
  for (const other of clients) {
    if (other === sourceClient || other.closed || !other.cryptoReady) continue;
    const otherVer = other.appVersion || null;
    const isOutdated = !otherVer || compareVersions(otherVer, latestClientVersion) < 0;
    if (!isOutdated) continue;
    other.sendJSON({
      type: 'version-status',
      status: 'outdated',
      clientVersion: otherVer,
      latestVersion: latestClientVersion,
      previousVersion: prevVersion,
      liveUpdate: true
    });
    pinged++;
  }
  if (pinged > 0) {
    console.log(`[Version] Pinged ${pinged} connected device(s) about update to v${latestClientVersion}`);
  }
  return pinged;
}

// All authenticated clients, session lookups & active rooms
const clients = new Set();
// Lookup by opaque session ID (for both WS & HTTP encrypted close beacons)
const sessionsById = new Map();
// HTTP polling client lookup: Map<sessionId, Client>
const httpClients = new Map();
// rooms: Map<roomName, { cover: string | null, members: Set<Client> }>
const rooms = new Map();

function isOriginAllowed(origin) {
  if (ALLOWED_ORIGINS.includes('*')) return true;
  if (!origin) return true;
  return ALLOWED_ORIGINS.includes(origin);
}

function applyCorsHeaders(req, res) {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes('*')) {
    res.setHeader('Access-Control-Allow-Origin', '*');
  } else if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept');
  res.setHeader('Access-Control-Max-Age', '86400');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Accel-Buffering', 'no');
}

// ================= APPLICATION-LAYER ENCRYPTION (ECDH P-256 + HKDF + AES-256-GCM) =================
function randomInt(min, max) {
  return min + crypto.randomInt(max - min + 1);
}

function deriveMask(nonce, label, length) {
  const labelBuf = Buffer.from(label, 'utf8');
  const out = Buffer.allocUnsafe(length);
  let written = 0;
  let counter = 0;
  while (written < length) {
    const block = crypto.createHash('sha256')
      .update(nonce)
      .update(labelBuf)
      .update(Buffer.from([counter & 0xff]))
      .digest();
    const take = Math.min(block.length, length - written);
    block.copy(out, written, 0, take);
    written += take;
    counter++;
  }
  return out;
}

function deriveSessionCrypto(sharedSecret, clientNonce, serverNonce) {
  const salt = Buffer.concat([clientNonce, serverNonce]);
  const okm = Buffer.from(crypto.hkdfSync('sha256', sharedSecret, salt, KDF_INFO, 80));
  return {
    c2sKey: okm.subarray(0, 32),
    s2cKey: okm.subarray(32, 64),
    c2sIvMask: okm.subarray(64, 72),
    s2cIvMask: okm.subarray(72, 80),
    txCounter: 0n
  };
}

function computePadLength(innerType, payloadLen) {
  if (innerType === INNER_JSON || innerType === INNER_CHAFF) {
    return randomInt(8, 24);
  }
  if (innerType === INNER_BATCH) {
    return randomInt(8, 24);
  }
  return randomInt(8, 32);
}

function encryptEnvelope(sessionCrypto, innerType, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '');
  const padLen = computePadLength(innerType, payload.length);
  // Zero-filled buffer safely clears padding bytes; AES-GCM ciphertext is indistinguishable from random
  const plain = Buffer.alloc(3 + payload.length + padLen);
  plain[0] = innerType;
  plain.writeUInt16BE(padLen, 1);
  if (payload.length > 0) {
    payload.copy(plain, 3);
  }

  sessionCrypto.txCounter += 1n;
  const iv = Buffer.allocUnsafe(12);
  crypto.randomBytes(4).copy(iv, 0);
  const cntBuf = Buffer.allocUnsafe(8);
  cntBuf.writeBigUInt64BE(sessionCrypto.txCounter, 0);
  for (let i = 0; i < 8; i++) {
    iv[4 + i] = cntBuf[i] ^ sessionCrypto.s2cIvMask[i];
  }

  const cipher = crypto.createCipheriv('aes-256-gcm', sessionCrypto.s2cKey, iv);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, ct, tag]);
}

function decryptEnvelope(sessionCrypto, encryptedBuf) {
  if (!sessionCrypto || !Buffer.isBuffer(encryptedBuf) || encryptedBuf.length < 12 + 3 + 16) {
    return null;
  }
  const iv = encryptedBuf.subarray(0, 12);
  const tag = encryptedBuf.subarray(encryptedBuf.length - 16);
  const ct = encryptedBuf.subarray(12, encryptedBuf.length - 16);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', sessionCrypto.c2sKey, iv);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
    if (plain.length < 3) return null;
    const innerType = plain[0];
    const padLen = plain.readUInt16BE(1);
    if (3 + padLen > plain.length) return null;
    const payload = plain.subarray(3, plain.length - padLen);
    return { innerType, payload };
  } catch (e) {
    return null;
  }
}

// Parse ClientHello: [clientNonce(16) || maskedClientPub(65) || maskedPadLen(1) || randomPad(padLen)]
function processClientHandshake(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 82 || buf.length > MAX_HANDSHAKE_BYTES) {
    return null;
  }
  const clientNonce = buf.subarray(0, 16);
  const maskC = deriveMask(clientNonce, 'hs-c', 66);
  const clientPubRaw = Buffer.allocUnsafe(65);
  for (let i = 0; i < 65; i++) {
    clientPubRaw[i] = buf[16 + i] ^ maskC[i];
  }
  const padLen = buf[81] ^ maskC[65];
  if (clientPubRaw[0] !== 0x04 || 82 + padLen !== buf.length) {
    return null;
  }

  let sharedSecret;
  let serverPubRaw;
  try {
    const ecdh = crypto.createECDH('prime256v1');
    serverPubRaw = ecdh.generateKeys();
    sharedSecret = ecdh.computeSecret(clientPubRaw);
  } catch (e) {
    return null;
  }

  const serverNonce = crypto.randomBytes(16);
  const sessionCrypto = deriveSessionCrypto(sharedSecret, clientNonce, serverNonce);
  return { serverNonce, serverPubRaw, sessionCrypto };
}

// Build WS ServerHello: [serverNonce(16) || maskedServerPub(65) || maskedPadLen(1) || randomPad]
function buildWsServerHello(serverNonce, serverPubRaw) {
  const padLen = randomInt(4, 12);
  const maskS = deriveMask(serverNonce, 'hs-s', 66);
  const out = Buffer.allocUnsafe(16 + 65 + 1 + padLen);
  serverNonce.copy(out, 0);
  for (let i = 0; i < 65; i++) {
    out[16 + i] = serverPubRaw[i] ^ maskS[i];
  }
  out[81] = padLen ^ maskS[65];
  crypto.randomBytes(padLen).copy(out, 82);
  return out;
}

// Build HTTP Sync ServerHello: [serverNonce(16) || maskedServerPub(65) || maskedInitLen(4) || encInit || randomPad]
function buildHttpServerHello(serverNonce, serverPubRaw, encInit) {
  const padLen = randomInt(4, 12);
  const maskS = deriveMask(serverNonce, 'hs-s', 69);
  const lenBuf = Buffer.allocUnsafe(4);
  lenBuf.writeUInt32BE(encInit.length, 0);

  const out = Buffer.allocUnsafe(16 + 65 + 4 + encInit.length + padLen);
  serverNonce.copy(out, 0);
  for (let i = 0; i < 65; i++) {
    out[16 + i] = serverPubRaw[i] ^ maskS[i];
  }
  for (let i = 0; i < 4; i++) {
    out[81 + i] = lenBuf[i] ^ maskS[65 + i];
  }
  encInit.copy(out, 85);
  crypto.randomBytes(padLen).copy(out, 85 + encInit.length);
  return out;
}

// ================= RFC 6455 WEBSOCKET HELPERS =================
function encodeFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || '');
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function encodeInnerBatch(items) {
  let total = 0;
  for (const item of items) {
    total += 5 + item.payload.length;
  }
  const out = Buffer.allocUnsafe(total);
  let offset = 0;
  for (const item of items) {
    out[offset] = item.frameType; // 1 = JSON UTF-8, 2 = Binary
    out.writeUInt32BE(item.payload.length, offset + 1);
    item.payload.copy(out, offset + 5);
    offset += 5 + item.payload.length;
  }
  return out;
}

// ================= ANTI-SPAM & RATE LIMITING =================
function createRateState() {
  return {
    jsonTimes: [],
    chatTimes: [],
    mtxTimes: [],
    lastChatAt: 0,
    lastChatText: '',
    lastChatDupCount: 0,
    lastChatDupAt: 0,
    chatStrikes: 0,
    chatMutedUntil: 0,
    fileStartTimes: [],
    fileChunkTimes: [],
    activeChunkTransferAt: 0,
    activeChunkBytes: 0,
    joinTimes: [],
    createRoomTimes: [],
    screenToggleTimes: [],
    adminFailTimes: [],
    lastNoticeByScope: {}
  };
}

function pruneAndCount(arr, now, windowMs) {
  const cutoff = now - windowMs;
  while (arr.length > 0 && arr[0] <= cutoff) {
    arr.shift();
  }
  return arr.length;
}

function consumeRateSlot(arr, now, windowMs, maxCount) {
  if (pruneAndCount(arr, now, windowMs) >= maxCount) {
    const retryAfterMs = Math.max(250, (arr[0] + windowMs) - now);
    return { allowed: false, retryAfterMs };
  }
  arr.push(now);
  return { allowed: true, retryAfterMs: 0 };
}

function sendRateLimitNotice(client, scope, message, retryAfterMs = 0) {
  const now = Date.now();
  const prev = client.rate.lastNoticeByScope[scope] || 0;
  if (now - prev < 1200) return;
  client.rate.lastNoticeByScope[scope] = now;
  client.sendJSON({
    type: 'rate-limit',
    scope,
    retryAfterMs: Math.max(0, Math.round(retryAfterMs)),
    message
  });
}

function createWsClient(socket) {
  return {
    id: crypto.randomBytes(4).toString('hex'),
    sessionId: crypto.randomBytes(16).toString('hex'),
    transport: 'ws',
    crypto: null,
    cryptoReady: false,
    handshakeTimer: null,
    name: 'User',
    room: null,
    appVersion: null,
    screenSharing: false,
    overrideTarget: null,
    overrideMode: null,
    isAdmin: false,
    isSuperAdmin: false,
    showAdminTag: false,
    hidden: false,
    trolls: new Set(),
    rate: createRateState(),
    missedPings: 0,
    lastSeen: Date.now(),
    closed: false,
    socket,
    markAlive() {
      this.missedPings = 0;
      this.lastSeen = Date.now();
    },
    sendJSON(obj) {
      if (this.closed || this.socket.destroyed || !this.cryptoReady) return;
      try {
        const enc = encryptEnvelope(this.crypto, INNER_JSON, Buffer.from(JSON.stringify(obj), 'utf8'));
        this.socket.write(encodeFrame(0x2, enc));
      } catch (e) {}
    },
    sendBinary(buf, dropIfBackedUp = false) {
      if (this.closed || this.socket.destroyed || !this.cryptoReady) return;
      if (dropIfBackedUp && this.socket.writableLength > 192 * 1024) return;
      if (!dropIfBackedUp && this.socket.writableLength > WS_MAX_BACKPRESSURE_BYTES) return;
      try {
        const enc = encryptEnvelope(this.crypto, INNER_BINARY, buf);
        this.socket.write(encodeFrame(0x2, enc));
      } catch (e) {}
    },
    ping() {
      if (this.closed || this.socket.destroyed || !this.cryptoReady) return;
      try {
        // Send both RFC 6455 control ping and an encrypted app-level ping for strict proxy keepalive
        this.socket.write(encodeFrame(0x9, Buffer.alloc(0)));
        this.sendJSON({ type: 'ping', ts: Date.now() });
      } catch (e) {}
    },
    close() {
      if (this.closed) return;
      this.closed = true;
      try {
        if (!this.socket.destroyed) {
          this.socket.write(encodeFrame(0x8, Buffer.alloc(0)));
          this.socket.end();
        }
      } catch (e) {}
    }
  };
}

function createHttpClient(sessionCrypto) {
  const client = {
    id: crypto.randomBytes(4).toString('hex'),
    sessionId: crypto.randomBytes(16).toString('hex'),
    transport: 'http',
    crypto: sessionCrypto,
    cryptoReady: true,
    name: 'User',
    room: null,
    appVersion: null,
    screenSharing: false,
    overrideTarget: null,
    overrideMode: null,
    isAdmin: false,
    isSuperAdmin: false,
    showAdminTag: false,
    hidden: false,
    trolls: new Set(),
    rate: createRateState(),
    lastSeen: Date.now(),
    closed: false,
    queue: [],
    queuedBytes: 0,
    pollRes: null,
    pollJson: false,
    pollTimer: null,
    batchTimer: null,
    markAlive() {
      this.lastSeen = Date.now();
    },
    flushPoll() {
      if (this.batchTimer) {
        clearTimeout(this.batchTimer);
        this.batchTimer = null;
      }
      if (!this.pollRes) return;
      const res = this.pollRes;
      const useJson = this.pollJson;
      this.pollRes = null;
      this.pollJson = false;
      if (this.pollTimer) {
        clearTimeout(this.pollTimer);
        this.pollTimer = null;
      }
      const items = this.queue.splice(0, this.queue.length);
      this.queuedBytes = 0;
      const rawBody = items.length
        ? encryptEnvelope(this.crypto, INNER_BATCH, encodeInnerBatch(items))
        : encryptEnvelope(this.crypto, INNER_CHAFF, Buffer.alloc(0));
      try {
        if (!res.writableEnded) {
          if (useJson) {
            const jsonBody = Buffer.from(JSON.stringify({ d: rawBody.toString('base64') }), 'utf8');
            res.writeHead(200, {
              'Content-Type': 'application/json; charset=utf-8',
              'Content-Length': jsonBody.length
            });
            res.end(jsonBody);
          } else {
            res.writeHead(200, {
              'Content-Type': 'application/octet-stream',
              'Content-Length': rawBody.length
            });
            res.end(rawBody);
          }
        }
      } catch (e) {}
    },
    enqueue(frameType, payloadBuf, dropIfBackedUp = false) {
      if (this.closed || !this.cryptoReady) return;
      if (dropIfBackedUp && (this.queue.length > 18 || this.queuedBytes > 384 * 1024)) {
        return;
      }
      while (this.queue.length > 0 && this.queuedBytes + payloadBuf.length > HTTP_MAX_QUEUE_BYTES) {
        const droppedIdx = this.queue.findIndex((item) => item.droppable);
        if (droppedIdx >= 0) {
          const [removed] = this.queue.splice(droppedIdx, 1);
          this.queuedBytes -= removed.payload.length;
        } else {
          break;
        }
      }
      if (this.queuedBytes + payloadBuf.length > HTTP_HARD_QUEUE_BYTES) {
        return;
      }
      this.queue.push({ frameType, payload: payloadBuf, droppable: dropIfBackedUp });
      this.queuedBytes += payloadBuf.length;

      if (this.pollRes) {
        if (frameType === INNER_JSON || !dropIfBackedUp) {
          this.flushPoll();
        } else if (!this.batchTimer) {
          this.batchTimer = setTimeout(() => this.flushPoll(), HTTP_BATCH_DELAY_MS);
        }
      }
    },
    attachPoll(res, useJson = false, holdMs = HTTP_POLL_HOLD_MS) {
      this.markAlive();
      if (this.pollRes) {
        const oldRes = this.pollRes;
        const oldJson = this.pollJson;
        this.pollRes = null;
        this.pollJson = false;
        if (this.pollTimer) {
          clearTimeout(this.pollTimer);
          this.pollTimer = null;
        }
        if (this.batchTimer) {
          clearTimeout(this.batchTimer);
          this.batchTimer = null;
        }
        try {
          if (!oldRes.writableEnded) {
            const chaff = encryptEnvelope(this.crypto, INNER_CHAFF, Buffer.alloc(0));
            if (oldJson) {
              const jsonBody = Buffer.from(JSON.stringify({ d: chaff.toString('base64') }), 'utf8');
              oldRes.writeHead(200, {
                'Content-Type': 'application/json; charset=utf-8',
                'Content-Length': jsonBody.length
              });
              oldRes.end(jsonBody);
            } else {
              oldRes.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Content-Length': chaff.length
              });
              oldRes.end(chaff);
            }
          }
        } catch (e) {}
      }

      this.pollRes = res;
      this.pollJson = Boolean(useJson);
      res.on('close', () => {
        if (this.pollRes === res) {
          this.pollRes = null;
          this.pollJson = false;
          if (this.pollTimer) {
            clearTimeout(this.pollTimer);
            this.pollTimer = null;
          }
          if (this.batchTimer) {
            clearTimeout(this.batchTimer);
            this.batchTimer = null;
          }
        }
      });

      if (this.queue.length > 0 || holdMs <= 0) {
        this.flushPoll();
        return;
      }

      this.pollTimer = setTimeout(() => {
        if (this.pollRes === res) {
          this.flushPoll();
        }
      }, holdMs);
    },
    sendJSON(obj) {
      if (this.closed) return;
      this.enqueue(INNER_JSON, Buffer.from(JSON.stringify(obj), 'utf8'), false);
    },
    sendBinary(buf, dropIfBackedUp = false) {
      if (this.closed) return;
      this.enqueue(INNER_BINARY, Buffer.isBuffer(buf) ? buf : Buffer.from(buf), dropIfBackedUp);
    },
    ping() {},
    close() {
      if (this.closed) return;
      this.closed = true;
      this.queue.length = 0;
      this.queuedBytes = 0;
      this.flushPoll();
    }
  };
  return client;
}

// ================= ROOM MANAGEMENT =================
function sanitizeCover(rawCover) {
  if (typeof rawCover !== 'string') return null;
  if (!rawCover.startsWith('data:image/')) return null;
  if (rawCover.length > MAX_COVER_CHARS) return null;
  return rawCover;
}

function publicName(client) {
  if (!client.isAdmin || !client.showAdminTag) return client.name;
  return client.isSuperAdmin ? `${client.name} (superadmin)` : `${client.name} (admin)`;
}

function getRoomList(forAdmin = false) {
  return Array.from(rooms.entries())
    .map(([name, info]) => {
      let visibleCount = 0;
      let hiddenCount = 0;
      for (const m of info.members) {
        if (m.hidden) hiddenCount++;
        else visibleCount++;
      }
      return {
        name,
        count: visibleCount,
        ...(forAdmin ? { hiddenCount } : {}),
        cover: info.cover || null
      };
    })
    .filter((r) => (forAdmin ? r.count + (r.hiddenCount || 0) > 0 : r.count > 0))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

function broadcastRoomList() {
  const publicPayload = { type: 'rooms', rooms: getRoomList(false) };
  const adminPayload = { type: 'rooms', rooms: getRoomList(true) };
  for (const c of clients) {
    c.sendJSON(c.isAdmin ? adminPayload : publicPayload);
  }
}

function broadcastRoomTrolls(roomName) {
  const roomObj = rooms.get(roomName);
  if (!roomObj) return;
  const map = {};
  for (const m of roomObj.members) {
    if (!m.hidden || m.isAdmin) {
      map[m.id] = Array.from(m.trolls);
    }
  }
  const payload = { type: 'admin-trolls-sync', map };
  for (const m of roomObj.members) {
    if (m.isAdmin) m.sendJSON(payload);
  }
}

function serializeRoomOverrides(roomObj) {
  const map = {};
  if (roomObj && roomObj.overrides) {
    for (const [targetId, info] of roomObj.overrides.entries()) {
      map[targetId] = info.mode;
    }
  }
  return map;
}

function broadcastRoomOverrides(roomName) {
  const roomObj = rooms.get(roomName);
  if (!roomObj) return;
  const map = serializeRoomOverrides(roomObj);
  const publicPayload = { type: 'override-state', map };
  for (const m of roomObj.members) {
    m.sendJSON(publicPayload);
    if (m.isAdmin) {
      m.sendJSON({
        type: 'admin-override-sync',
        targetId: m.overrideTarget || null,
        mode: m.overrideMode || 'off'
      });
    }
  }
}

function clearOverridesInvolving(roomName, clientId) {
  const roomObj = rooms.get(roomName);
  if (!roomObj || !roomObj.overrides || !roomObj.overrides.size) return false;
  let changed = false;
  for (const [targetId, info] of Array.from(roomObj.overrides.entries())) {
    if (targetId === clientId || info.adminId === clientId) {
      roomObj.overrides.delete(targetId);
      changed = true;
      for (const m of roomObj.members) {
        if (m.id === info.adminId && m.overrideTarget === targetId) {
          m.overrideTarget = null;
          m.overrideMode = null;
        }
      }
    }
  }
  if (changed) {
    broadcastRoomOverrides(roomName);
  }
  return changed;
}

function leaveRoom(client) {
  if (!client.room) return;
  const roomName = client.room;
  const wasHidden = client.hidden;
  const roomObj = rooms.get(roomName);
  client.room = null;
  client.hidden = false;
  client.screenSharing = false;
  client.overrideTarget = null;
  client.overrideMode = null;
  if (client.rate) {
    client.rate.activeChunkTransferAt = 0;
    client.rate.activeChunkBytes = 0;
  }
  client.trolls.clear();
  if (roomObj) {
    roomObj.members.delete(client);
    clearOverridesInvolving(roomName, client.id);
    if (!wasHidden) {
      for (const other of roomObj.members) {
        other.sendJSON({ type: 'peer-left', peerId: client.id });
      }
      broadcastRoomTrolls(roomName);
    }
    if (roomObj.members.size === 0) rooms.delete(roomName);
  }
  broadcastRoomList();
}

function disconnectClient(client) {
  if (!client || client.closed) return;
  client.closed = true;
  if (client.handshakeTimer) {
    clearTimeout(client.handshakeTimer);
    client.handshakeTimer = null;
  }
  leaveRoom(client);
  clients.delete(client);
  if (client.sessionId) {
    sessionsById.delete(client.sessionId);
  }
  if (client.transport === 'http') {
    httpClients.delete(client.sessionId);
    client.queue.length = 0;
    client.queuedBytes = 0;
    client.flushPoll();
  } else if (client.socket) {
    try {
      if (!client.socket.destroyed) client.socket.destroy();
    } catch (e) {}
  }
}

function joinRoom(client, rawRoom, rawName, rawCover) {
  const roomName = String(rawRoom || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 40);
  if (!roomName) return;

  if (client.room === roomName) return;

  if (!client.isAdmin) {
    const now = Date.now();
    const joinCheck = consumeRateSlot(client.rate.joinTimes, now, JOIN_WINDOW_MS, JOIN_MAX_PER_WINDOW);
    if (!joinCheck.allowed) {
      sendRateLimitNotice(client, 'room', `Slow down — wait ${Math.ceil(joinCheck.retryAfterMs / 1000)}s before switching rooms again.`, joinCheck.retryAfterMs);
      return;
    }
    if (!rooms.has(roomName)) {
      const createCheck = consumeRateSlot(client.rate.createRoomTimes, now, CREATE_ROOM_WINDOW_MS, CREATE_ROOM_MAX_PER_WINDOW);
      if (!createCheck.allowed) {
        sendRateLimitNotice(client, 'room', `Too many new rooms created. Wait ${Math.ceil(createCheck.retryAfterMs / 1000)}s.`, createCheck.retryAfterMs);
        return;
      }
    }
  }

  leaveRoom(client);

  client.name = String(rawName || client.name || 'User').trim().slice(0, 28) || 'User';
  client.room = roomName;
  // Admins join silently in stealth mode until they explicitly enable presence
  client.hidden = Boolean(client.isAdmin);

  const cleanCover = sanitizeCover(rawCover);
  if (!rooms.has(roomName)) {
    rooms.set(roomName, { cover: cleanCover, members: new Set(), overrides: new Map() });
  } else if (cleanCover && !rooms.get(roomName).cover) {
    rooms.get(roomName).cover = cleanCover;
  }

  const roomObj = rooms.get(roomName);
  const members = roomObj.members;

  const peers = [];
  for (const other of members) {
    if (!other.hidden) {
      peers.push({
        peerId: other.id,
        name: publicName(other),
        screenSharing: Boolean(other.screenSharing)
      });
    }
    if (!client.hidden) {
      other.sendJSON({
        type: 'peer-joined',
        peerId: client.id,
        name: publicName(client)
      });
    }
  }

  members.add(client);
  client.sendJSON({
    type: 'room-state',
    room: roomName,
    peers,
    hidden: client.hidden,
    overrides: serializeRoomOverrides(roomObj)
  });
  broadcastRoomTrolls(roomName);
  broadcastRoomList();
}

function handleTextMessage(client, text) {
  client.markAlive();
  let msg;
  try {
    msg = JSON.parse(text);
  } catch (e) {
    return;
  }

  if (msg.type === 'ping') {
    client.sendJSON({ type: 'pong', ts: msg.ts || Date.now() });
    return;
  }
  if (msg.type === 'pong') {
    return;
  }
  if (msg.type === 'close') {
    disconnectClient(client);
    return;
  }

  if (msg.type !== 'version-check' && !client.isAdmin) {
    const floodCheck = consumeRateSlot(client.rate.jsonTimes, Date.now(), JSON_FLOOD_WINDOW_MS, JSON_FLOOD_MAX_PER_WINDOW);
    if (!floodCheck.allowed) {
      sendRateLimitNotice(client, 'general', 'Too many requests. Slow down for a moment.', floodCheck.retryAfterMs);
      return;
    }
  }

  if (msg.type === 'version-check') {
    const norm = normalizeVersion(msg.version);
    if (!norm) {
      if (latestClientVersion) {
        client.sendJSON({
          type: 'version-status',
          status: 'outdated',
          clientVersion: null,
          latestVersion: latestClientVersion
        });
      }
      return;
    }

    const clientVer = norm.raw;
    client.appVersion = clientVer;

    if (!latestClientVersion) {
      latestClientVersion = clientVer;
      saveLatestVersion(latestClientVersion);
      console.log(`[Version] Initial highest client version logged: v${latestClientVersion}`);
      client.sendJSON({
        type: 'version-status',
        status: 'latest',
        clientVersion: clientVer,
        latestVersion: latestClientVersion
      });
      pingConnectedClientsOfUpdate(client, null);
      return;
    }

    const cmp = compareVersions(clientVer, latestClientVersion);
    if (cmp > 0) {
      const prevVersion = latestClientVersion;
      latestClientVersion = clientVer;
      saveLatestVersion(latestClientVersion);
      console.log(`[Version] New highest client version logged: v${latestClientVersion} (was v${prevVersion})`);
      client.sendJSON({
        type: 'version-status',
        status: 'latest',
        clientVersion: clientVer,
        latestVersion: latestClientVersion
      });
      pingConnectedClientsOfUpdate(client, prevVersion);
    } else if (cmp === 0) {
      client.sendJSON({
        type: 'version-status',
        status: 'latest',
        clientVersion: clientVer,
        latestVersion: latestClientVersion
      });
    } else {
      client.sendJSON({
        type: 'version-status',
        status: 'outdated',
        clientVersion: clientVer,
        latestVersion: latestClientVersion
      });
    }
    return;
  }

  if (msg.type === 'join') {
    joinRoom(client, msg.room, msg.name, msg.cover);
  } else if (msg.type === 'leave') {
    leaveRoom(client);
  } else if (msg.type === 'rooms') {
    client.sendJSON({ type: 'rooms', rooms: getRoomList(client.isAdmin) });
  } else if (msg.type === 'admin-auth') {
    const now = Date.now();
    if (pruneAndCount(client.rate.adminFailTimes, now, ADMIN_AUTH_WINDOW_MS) >= ADMIN_AUTH_MAX_FAILS) {
      client.sendJSON({ type: 'admin-auth', ok: false });
      sendRateLimitNotice(client, 'admin', 'Too many failed admin attempts. Try again in a minute.', ADMIN_AUTH_WINDOW_MS);
      return;
    }
    const pw = String(msg.password || '').trim();
    const isSuper = pw === SUPERADMIN_PASSWORD;
    const ok = isSuper || pw === ADMIN_PASSWORD;
    if (!ok) {
      client.rate.adminFailTimes.push(now);
    } else {
      client.rate.adminFailTimes.length = 0;
    }
    client.isAdmin = ok;
    client.isSuperAdmin = isSuper;
    if (ok) {
      client.showAdminTag = msg.showAdminTag === true;
    }
    client.sendJSON({ type: 'admin-auth', ok, superAdmin: isSuper });
    if (ok) {
      client.sendJSON({ type: 'rooms', rooms: getRoomList(true) });
      if (client.room) {
        broadcastRoomTrolls(client.room);
        broadcastRoomOverrides(client.room);
      }
      if (client.room && !client.hidden) {
        const roomObj = rooms.get(client.room);
        if (roomObj) {
          for (const other of roomObj.members) {
            if (other !== client) {
              other.sendJSON({ type: 'peer-updated', peerId: client.id, name: publicName(client) });
            }
          }
        }
      }
    }
  } else if (msg.type === 'admin-exit') {
    const wasHidden = client.hidden;
    const prevRoom = client.room;
    client.isAdmin = false;
    client.isSuperAdmin = false;
    client.showAdminTag = false;
    client.overrideTarget = null;
    client.overrideMode = null;
    if (prevRoom) {
      clearOverridesInvolving(prevRoom, client.id);
    }
    if (client.room && wasHidden) {
      leaveRoom(client);
    } else if (client.room) {
      const roomObj = rooms.get(client.room);
      if (roomObj) {
        for (const other of roomObj.members) {
          if (other !== client) {
            other.sendJSON({ type: 'peer-updated', peerId: client.id, name: publicName(client) });
          }
        }
      }
    }
    client.sendJSON({ type: 'rooms', rooms: getRoomList(false) });
  } else if (msg.type === 'admin-presence' && client.isAdmin && client.room) {
    const wantVisible = Boolean(msg.visible);
    const roomObj = rooms.get(client.room);
    if (!roomObj) return;
    if (wantVisible && client.hidden) {
      client.hidden = false;
      for (const other of roomObj.members) {
        if (other !== client) {
          other.sendJSON({ type: 'peer-joined', peerId: client.id, name: publicName(client) });
        }
      }
      client.sendJSON({ type: 'admin-presence', visible: true });
      broadcastRoomList();
    } else if (!wantVisible && !client.hidden) {
      client.hidden = true;
      client.screenSharing = false;
      for (const other of roomObj.members) {
        if (other !== client) {
          other.sendJSON({ type: 'peer-left', peerId: client.id });
        }
      }
      client.sendJSON({ type: 'admin-presence', visible: false });
      broadcastRoomList();
    }
  } else if (msg.type === 'admin-tag' && client.isAdmin) {
    client.showAdminTag = Boolean(msg.showAdminTag);
    if (client.room && !client.hidden) {
      const roomObj = rooms.get(client.room);
      if (roomObj) {
        for (const other of roomObj.members) {
          if (other !== client) {
            other.sendJSON({ type: 'peer-updated', peerId: client.id, name: publicName(client) });
          }
        }
      }
    }
  } else if (msg.type === 'admin-announce' && client.isAdmin && client.room) {
    const clean = String(msg.text || '').trim().slice(0, 500);
    if (!clean) return;
    const roomObj = rooms.get(client.room);
    if (roomObj) {
      for (const member of roomObj.members) {
        member.sendJSON({ type: 'system', text: `[Notice] ${clean}` });
      }
    }
  } else if (msg.type === 'admin-troll' && client.isAdmin && client.room) {
    const toggleTrolls = new Set([
      'corrupt-video',
      'deepfry-video',
      'freeze-video',
      'fnaf-twitch',
      'datamosh-video',
      'corrupt-audio',
      'cutout-audio',
      'echo-audio'
    ]);
    const action = String(msg.action || '');
    if (!toggleTrolls.has(action) && action !== 'popup' && action !== 'reset') return;
    const targetId = msg.targetId ? String(msg.targetId) : 'all';
    const value = typeof msg.value === 'string' ? msg.value.trim().slice(0, 140) : '';
    const forceOff = Boolean(msg.forceOff);
    const roomObj = rooms.get(client.room);
    if (!roomObj) return;

    for (const member of roomObj.members) {
      if (targetId === 'all') {
        if (member === client && action !== 'reset') continue;
      } else if (member.id !== targetId) {
        continue;
      }
      if (member.isSuperAdmin && !client.isSuperAdmin && action !== 'reset') {
        if (targetId !== 'all') {
          client.sendJSON({ type: 'system', text: 'Cannot apply trolls to a superadmin.' });
        }
        continue;
      }

      if (action === 'popup') {
        member.sendJSON({ type: 'troll', action: 'popup', value });
      } else if (action === 'reset') {
        member.trolls.clear();
        member.sendJSON({ type: 'troll-state', trolls: [] });
      } else {
        if (forceOff || member.trolls.has(action)) {
          member.trolls.delete(action);
        } else {
          member.trolls.add(action);
        }
        member.sendJSON({ type: 'troll-state', trolls: Array.from(member.trolls) });
      }
    }
    if (action !== 'popup') {
      broadcastRoomTrolls(client.room);
    }
  } else if (msg.type === 'admin-override' && client.isAdmin && client.room) {
    const roomObj = rooms.get(client.room);
    if (!roomObj) return;
    const mode = String(msg.mode || 'off');
    if (mode !== 'hq' && mode !== 'lq' && mode !== 'off') return;

    // Remove any existing override currently controlled by this admin
    for (const [tid, info] of Array.from(roomObj.overrides.entries())) {
      if (info.adminId === client.id) {
        roomObj.overrides.delete(tid);
      }
    }
    client.overrideTarget = null;
    client.overrideMode = null;

    if (mode !== 'off' && msg.targetId) {
      const targetId = String(msg.targetId);
      let targetClient = null;
      for (const m of roomObj.members) {
        if (m.id === targetId && m !== client && !m.hidden) {
          targetClient = m;
          break;
        }
      }
      if (targetClient && targetClient.isSuperAdmin && !client.isSuperAdmin) {
        client.sendJSON({ type: 'system', text: 'Cannot override a superadmin.' });
        targetClient = null;
      }
      if (targetClient) {
        // If another admin was overriding this same target, clear their pointer
        const existing = roomObj.overrides.get(targetId);
        if (existing) {
          for (const m of roomObj.members) {
            if (m.id === existing.adminId && m.overrideTarget === targetId) {
              m.overrideTarget = null;
              m.overrideMode = null;
            }
          }
        }
        roomObj.overrides.set(targetId, { adminId: client.id, mode });
        client.overrideTarget = targetId;
        client.overrideMode = mode;
      }
    }
    broadcastRoomOverrides(client.room);
  } else if (msg.type === 'admin-kick' && client.isAdmin && msg.peerId) {
    for (const c of clients) {
      if (c.id === msg.peerId && c !== client) {
        if (c.isSuperAdmin) {
          client.sendJSON({ type: 'system', text: 'Cannot kick a superadmin from a lobby.' });
          break;
        }
        leaveRoom(c);
        c.sendJSON({ type: 'kicked', reason: 'Removed from room by admin.' });
        break;
      }
    }
  } else if (msg.type === 'admin-close-room' && client.isAdmin && msg.room) {
    const roomObj = rooms.get(String(msg.room));
    if (roomObj) {
      const hasSuperAdmin = Array.from(roomObj.members).some((m) => m.isSuperAdmin && m !== client);
      if (hasSuperAdmin && !client.isSuperAdmin) {
        client.sendJSON({ type: 'system', text: 'Cannot close a room while a superadmin is inside.' });
        return;
      }
      for (const member of Array.from(roomObj.members)) {
        if (member.isSuperAdmin && member !== client) continue;
        roomObj.members.delete(member);
        member.room = null;
        member.hidden = false;
        member.screenSharing = false;
        member.overrideTarget = null;
        member.overrideMode = null;
        member.sendJSON({ type: 'kicked', reason: `Room "${msg.room}" was closed by admin.` });
      }
      if (roomObj.members.size === 0) {
        rooms.delete(String(msg.room));
      }
      broadcastRoomList();
    }
  } else if (msg.type === 'screen-state' && client.room) {
    const active = Boolean(msg.active) && !client.hidden;
    if (client.screenSharing === active) return;
    if (!client.isAdmin) {
      const screenCheck = consumeRateSlot(client.rate.screenToggleTimes, Date.now(), SCREEN_TOGGLE_WINDOW_MS, SCREEN_MAX_TOGGLES_PER_WINDOW);
      if (!screenCheck.allowed) {
        sendRateLimitNotice(client, 'screen', `Wait ${Math.ceil(screenCheck.retryAfterMs / 1000)}s before toggling screen share again.`, screenCheck.retryAfterMs);
        return;
      }
    }
    client.screenSharing = active;
    const roomObj = rooms.get(client.room);
    if (roomObj) {
      for (const other of roomObj.members) {
        if (other !== client) {
          other.sendJSON({
            type: 'peer-screen',
            peerId: client.id,
            active
          });
        }
      }
    }
  } else if (msg.type === 'chat' && client.room) {
    const rawText = String(msg.text || '');
    const isMtxPacket = rawText.startsWith(MTX_SIG);
    const clean = isMtxPacket
      ? rawText.trim().slice(0, 4000)
      : rawText.trim().replace(/\n{4,}/g, '\n\n\n').slice(0, 1000);
    if (!clean) return;

    const now = Date.now();
    if (isMtxPacket) {
      const mtxCheck = consumeRateSlot(client.rate.mtxTimes, now, MTX_WINDOW_MS, MTX_MAX_PER_WINDOW);
      if (!mtxCheck.allowed) return;
    } else if (!client.isAdmin) {
      const r = client.rate;
      if (r.chatMutedUntil > now) {
        const waitMs = r.chatMutedUntil - now;
        sendRateLimitNotice(client, 'chat', `Spam cooldown active — wait ${Math.ceil(waitMs / 1000)}s before sending another message.`, waitMs);
        return;
      }

      const normText = clean.toLowerCase().replace(/\s+/g, ' ');
      const tooFast = (now - r.lastChatAt) < CHAT_MIN_INTERVAL_MS;
      const isDup = normText === r.lastChatText && (now - r.lastChatDupAt) < CHAT_DUP_WINDOW_MS;
      const dupExceeded = isDup && r.lastChatDupCount >= CHAT_MAX_DUPLICATES;
      const windowCheck = tooFast || dupExceeded
        ? { allowed: false, retryAfterMs: tooFast ? (CHAT_MIN_INTERVAL_MS - (now - r.lastChatAt)) : 3000 }
        : consumeRateSlot(r.chatTimes, now, CHAT_WINDOW_MS, CHAT_MAX_PER_WINDOW);

      if (!windowCheck.allowed) {
        r.chatStrikes++;
        if (r.chatStrikes >= 3) {
          const muteMs = r.chatStrikes >= 5 ? 15000 : 5000;
          r.chatMutedUntil = now + muteMs;
          sendRateLimitNotice(client, 'chat', `Too much spam — chat paused for ${Math.ceil(muteMs / 1000)}s.`, muteMs);
        } else if (dupExceeded) {
          sendRateLimitNotice(client, 'chat', 'Please do not spam the same message repeatedly.', 3000);
        } else {
          sendRateLimitNotice(client, 'chat', `Slow down — wait ${Math.max(1, Math.ceil(windowCheck.retryAfterMs / 1000))}s before sending another message.`, windowCheck.retryAfterMs);
        }
        return;
      }

      r.lastChatAt = now;
      if (isDup) {
        r.lastChatDupCount++;
        r.lastChatDupAt = now;
      } else {
        r.lastChatText = normText;
        r.lastChatDupCount = 1;
        r.lastChatDupAt = now;
      }
      if (r.chatStrikes > 0 && r.chatTimes.length <= 2) {
        r.chatStrikes = Math.max(0, r.chatStrikes - 1);
      }
    }

    const roomObj = rooms.get(client.room);
    if (roomObj) {
      const senderName = publicName(client);
      for (const other of roomObj.members) {
        if (other !== client) {
          other.sendJSON({
            type: 'chat',
            from: client.id,
            name: senderName,
            text: clean
          });
        }
      }
    }
  }
}

// Decrypted binary relay:
// Incoming: [kind(1: 1=video, 2=audio, 3=file, 4=screen, 5=file-chunk, 6=override-video, 7=override-audio), ...payload]
// Outgoing: [kind(1), peerIdLen(1), ...peerIdBytes, ...payload] (re-encrypted per recipient)
function handleBinaryMessage(client, data) {
  client.markAlive();
  if (!client.room || data.length < 2) return;
  const kind = data[0];
  if (kind !== 1 && kind !== 2 && kind !== 3 && kind !== 4 && kind !== 5 && kind !== 6 && kind !== 7) return;
  if (kind === 5 && data.length >= 3 && (data[1] === FILE_CHUNK_END || data[1] === FILE_CHUNK_CANCEL)) {
    client.rate.activeChunkTransferAt = 0;
    client.rate.activeChunkBytes = 0;
  }

  const roomObj = rooms.get(client.room);
  if (!roomObj || roomObj.members.size <= 1) return;

  // Admin signal override packets (kind 6 = override video, kind 7 = override audio)
  // Allowed even when admin is in stealth mode; sender ID is rewritten to the target's peerId.
  if (kind === 6 || kind === 7) {
    if (!client.isAdmin || !client.overrideTarget) return;
    const ov = roomObj.overrides && roomObj.overrides.get(client.overrideTarget);
    if (!ov || ov.adminId !== client.id) return;
    const targetIdBuf = Buffer.from(client.overrideTarget, 'ascii');
    const out = Buffer.allocUnsafe(2 + targetIdBuf.length + (data.length - 1));
    out[0] = kind;
    out[1] = targetIdBuf.length;
    targetIdBuf.copy(out, 2);
    data.copy(out, 2 + targetIdBuf.length, 1);

    const isDroppable = kind === 6;
    for (const member of roomObj.members) {
      // Never echo override audio back to the admin; DO echo override video so admin sees their override feed live on the target's tile
      if (kind === 7 && member === client) continue;
      member.sendBinary(out, isDroppable);
    }
    return;
  }

  // Never leak normal video, audio, or screen while an admin is in stealth mode
  if (client.hidden && (kind === 1 || kind === 2 || kind === 4)) return;

  // In HQ override mode, completely suppress the target user's real camera & voice
  if ((kind === 1 || kind === 2) && roomObj.overrides) {
    const ov = roomObj.overrides.get(client.id);
    if (ov && ov.mode === 'hq') return;
  }

  const now = Date.now();
  if (kind === 3) {
    if (data.length > MAX_DIRECT_FILE_PACKET_BYTES) {
      sendRateLimitNotice(client, 'file', 'Large files must use optimized chunked transfer.', 1000);
      return;
    }
    if (!client.isAdmin) {
      const fileCheck = consumeRateSlot(client.rate.fileStartTimes, now, FILE_START_WINDOW_MS, FILE_MAX_STARTS_PER_WINDOW);
      if (!fileCheck.allowed) {
        sendRateLimitNotice(client, 'file', `Too many files sent quickly. Wait ${Math.ceil(fileCheck.retryAfterMs / 1000)}s.`, fileCheck.retryAfterMs);
        return;
      }
    }
  } else if (kind === 5) {
    if (data.length < 3 || data.length > MAX_FILE_CHUNK_PACKET_BYTES) {
      return;
    }
    const sub = data[1];
    if (sub !== FILE_CHUNK_START && sub !== FILE_CHUNK_DATA && sub !== FILE_CHUNK_END && sub !== FILE_CHUNK_CANCEL) {
      return;
    }
    if (sub === FILE_CHUNK_START) {
      if (data.length >= 7) {
        const metaLen = data.readUInt32BE(2);
        if (6 + metaLen <= data.length) {
          try {
            const meta = JSON.parse(data.subarray(6, 6 + metaLen).toString('utf8'));
            if (meta && Number(meta.size) > MAX_FILE_TRANSFER_BYTES) {
              sendRateLimitNotice(client, 'file', 'File too large. Maximum file size is 256 MB.', 1500);
              return;
            }
          } catch (e) {}
        }
      }
      if (client.rate.activeChunkTransferAt && (now - client.rate.activeChunkTransferAt) < 60000) {
        sendRateLimitNotice(client, 'file', 'Wait for your current large file transfer to finish before starting another.', 2000);
        return;
      }
      if (!client.isAdmin) {
        const fileCheck = consumeRateSlot(client.rate.fileStartTimes, now, FILE_START_WINDOW_MS, FILE_MAX_STARTS_PER_WINDOW);
        if (!fileCheck.allowed) {
          sendRateLimitNotice(client, 'file', `Too many files sent quickly. Wait ${Math.ceil(fileCheck.retryAfterMs / 1000)}s.`, fileCheck.retryAfterMs);
          return;
        }
      }
      client.rate.activeChunkTransferAt = now;
      client.rate.activeChunkBytes = 0;
    } else if (sub === FILE_CHUNK_DATA) {
      const chunkCheck = consumeRateSlot(client.rate.fileChunkTimes, now, FILE_CHUNK_WINDOW_MS, FILE_MAX_CHUNKS_PER_SEC);
      if (!chunkCheck.allowed) return;
      client.rate.activeChunkBytes += Math.max(0, data.length - 8);
      if (client.rate.activeChunkBytes > MAX_FILE_TRANSFER_BYTES + 256 * 1024) {
        client.rate.activeChunkTransferAt = 0;
        client.rate.activeChunkBytes = 0;
        sendRateLimitNotice(client, 'file', 'Transfer stopped: file exceeded the 256 MB limit.', 2000);
        return;
      }
      client.rate.activeChunkTransferAt = now;
    } else if (sub === FILE_CHUNK_END || sub === FILE_CHUNK_CANCEL) {
      client.rate.activeChunkTransferAt = 0;
      client.rate.activeChunkBytes = 0;
    }
  }

  const idBuf = Buffer.from(client.id, 'ascii');
  const out = Buffer.allocUnsafe(2 + idBuf.length + (data.length - 1));
  out[0] = kind;
  out[1] = idBuf.length;
  idBuf.copy(out, 2);
  data.copy(out, 2 + idBuf.length, 1);

  const isDroppable = kind === 1 || kind === 4;
  for (const other of roomObj.members) {
    if (other !== client) {
      other.sendBinary(out, isDroppable);
    }
  }
}

function handleDecryptedEnvelope(client, encryptedBuf) {
  const envelope = decryptEnvelope(client.crypto, encryptedBuf);
  if (!envelope) {
    return false;
  }
  client.markAlive();
  if (envelope.innerType === INNER_JSON) {
    handleTextMessage(client, envelope.payload.toString('utf8'));
  } else if (envelope.innerType === INNER_BINARY) {
    handleBinaryMessage(client, envelope.payload);
  }
  // INNER_CHAFF is intentionally ignored after authentication
  return true;
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, total));
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function decodeHttpPayload(req, buf) {
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (ct.includes('application/octet-stream')) {
    return buf;
  }
  const str = buf.toString('utf8').trim();
  if (!str) return Buffer.alloc(0);
  if (str[0] === '{') {
    try {
      const obj = JSON.parse(str);
      if (obj && typeof obj.d === 'string') {
        return Buffer.from(obj.d, 'base64');
      }
    } catch (e) {
      return Buffer.alloc(0);
    }
  }
  return Buffer.from(str, 'base64');
}

function authenticateHttpClient(parsed) {
  const sid = parsed.searchParams.get('s');
  if (!sid) return null;
  const client = httpClients.get(String(sid));
  if (!client || client.closed || !client.cryptoReady) return null;
  return client;
}

function safeParseUrl(req) {
  try {
    return new URL(req.url || '/', 'http://localhost');
  } catch (e) {
    return null;
  }
}

// ================= HEADLESS ENCRYPTED HTTP + WEBSOCKET SERVER =================
const server = http.createServer((req, res) => {
  applyCorsHeaders(req, res);

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  if (!isOriginAllowed(req.headers.origin)) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end('Forbidden');
    return;
  }

  const parsed = safeParseUrl(req);
  if (!parsed) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    res.end('Bad Request');
    return;
  }

  // Neutral status endpoint (also handles Render's / and /health checks without leaking app details)
  const isRootGetSync = req.method === 'GET' && parsed.pathname === '/' && parsed.searchParams.has('d');
  if (req.method === 'GET' && !isRootGetSync && (parsed.pathname === '/' || parsed.pathname === '/health' || parsed.pathname === '/api/health' || parsed.pathname === '/v1/status')) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true,"v":2,"m":2}');
    return;
  }

  // ---- Encrypted HTTPS Fallback Endpoints (supports /v1/sync and root /, via POST or compact GET ?d=<base64url>) ----
  if (
    ((req.method === 'POST' || req.method === 'GET') && parsed.pathname === '/v1/sync')
    || (req.method === 'POST' && parsed.pathname === '/')
    || isRootGetSync
  ) {
    const useJson = req.method === 'GET'
      || parsed.searchParams.get('f') === 'j'
      || !String(req.headers['content-type'] || '').toLowerCase().includes('application/octet-stream');
    const getHandshakeBuf = req.method === 'GET'
      ? new Promise((resolve, reject) => {
          const dParam = String(parsed.searchParams.get('d') || '');
          if (!dParam || dParam.length > MAX_HANDSHAKE_BYTES * 2) {
            return reject(Object.assign(new Error('Invalid handshake'), { statusCode: 400 }));
          }
          resolve(Buffer.from(dParam.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
        })
      : readRequestBody(req, MAX_HANDSHAKE_BYTES).then((rawBuf) => decodeHttpPayload(req, rawBuf));

    getHandshakeBuf
      .then((buf) => {
        const hs = processClientHandshake(buf);
        if (!hs) {
          res.writeHead(400, { 'Content-Type': 'text/plain' });
          res.end('Bad Request');
          return;
        }
        const client = createHttpClient(hs.sessionCrypto);
        clients.add(client);
        sessionsById.set(client.sessionId, client);
        httpClients.set(client.sessionId, client);

        // Keep initial handshake response tiny (~50 bytes); deliver room list + covers on the first poll
        const initPayload = Buffer.from(JSON.stringify({
          peerId: client.id,
          sid: client.sessionId
        }), 'utf8');
        const encInit = encryptEnvelope(client.crypto, INNER_JSON, initPayload);
        const body = buildHttpServerHello(hs.serverNonce, hs.serverPubRaw, encInit);
        client.sendJSON({ type: 'rooms', rooms: getRoomList() });

        if (useJson) {
          const jsonBody = Buffer.from(JSON.stringify({ d: body.toString('base64') }), 'utf8');
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': jsonBody.length
          });
          res.end(jsonBody);
        } else {
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Length': body.length
          });
          res.end(body);
        }
      })
      .catch((err) => {
        if (!res.headersSent) {
          res.writeHead(err.statusCode || 400, { 'Content-Type': 'text/plain' });
          res.end('Bad Request');
        }
      });
    return;
  }

  // Encrypted long/short-poll downstream feed
  if (req.method === 'GET' && parsed.pathname === '/v1/feed') {
    const client = authenticateHttpClient(parsed);
    if (!client) {
      res.writeHead(401, { 'Content-Type': 'text/plain' });
      res.end('Unauthorized');
      return;
    }
    const useJson = parsed.searchParams.get('f') === 'j';
    const rawWait = Number(parsed.searchParams.get('w'));
    const holdMs = Number.isFinite(rawWait)
      ? Math.max(0, Math.min(HTTP_POLL_MAX_HOLD_MS, rawWait))
      : HTTP_POLL_HOLD_MS;
    client.attachPoll(res, useJson, holdMs);
    return;
  }

  // Encrypted upstream message push
  if (req.method === 'POST' && parsed.pathname === '/v1/push') {
    const client = authenticateHttpClient(parsed);
    if (!client) {
      res.writeHead(401, { 'Content-Type': 'text/plain' });
      res.end('Unauthorized');
      return;
    }
    readRequestBody(req, MAX_FRAME_BYTES)
      .then((rawBuf) => {
        const buf = decodeHttpPayload(req, rawBuf);
        const ok = handleDecryptedEnvelope(client, buf);
        if (!ok) {
          res.writeHead(400, { 'Content-Type': 'text/plain' });
          res.end('Bad Request');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end('{"ok":true}');
      })
      .catch((err) => {
        if (!res.headersSent) {
          res.writeHead(err.statusCode || 400, { 'Content-Type': 'text/plain' });
          res.end('Bad Request');
        }
      });
    return;
  }

  // Encrypted tab-close disconnect beacon (called via navigator.sendBeacon for both WS & HTTP)
  if (req.method === 'POST' && parsed.pathname === '/v1/close') {
    const sid = parsed.searchParams.get('s');
    const client = sid ? sessionsById.get(String(sid)) : null;
    readRequestBody(req, 4096)
      .then((rawBuf) => {
        const buf = decodeHttpPayload(req, rawBuf);
        if (client && !client.closed && client.cryptoReady) {
          const envelope = decryptEnvelope(client.crypto, buf);
          if (envelope && envelope.innerType === INNER_JSON) {
            try {
              const msg = JSON.parse(envelope.payload.toString('utf8'));
              if (msg && msg.type === 'close') {
                disconnectClient(client);
              }
            } catch (e) {}
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end('{"ok":true}');
      })
      .catch(() => {
        if (!res.headersSent) {
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end('{"ok":true}');
        }
      });
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not Found');
});

// Render-recommended Node.js timeouts to prevent intermittent 502s behind Render's proxy
server.keepAliveTimeout = 120000;
server.headersTimeout = 125000;

server.on('upgrade', (req, socket, head) => {
  let client = null;
  const cleanup = () => {
    if (client) {
      disconnectClient(client);
    } else if (!socket.destroyed) {
      try { socket.destroy(); } catch (e) {}
    }
  };
  socket.on('error', cleanup);
  socket.on('close', cleanup);
  socket.on('end', cleanup);

  if (!isOriginAllowed(req.headers.origin)) {
    socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  const parsed = safeParseUrl(req);
  if (!parsed || (parsed.pathname !== '/' && parsed.pathname !== '/ws' && parsed.pathname !== '/v1/stream')) {
    socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  const upgradeHeader = String(req.headers.upgrade || '').toLowerCase();
  const key = req.headers['sec-websocket-key'];
  if (!key || !upgradeHeader.includes('websocket')) {
    socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }

  const accept = crypto.createHash('sha1').update(key.trim() + WS_GUID).digest('base64');
  socket.setTimeout(0);
  socket.setNoDelay(true);
  socket.setKeepAlive(true, 15000);
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );

  client = createWsClient(socket);
  client.handshakeTimer = setTimeout(() => {
    if (client && !client.cryptoReady) {
      disconnectClient(client);
    }
  }, HANDSHAKE_TIMEOUT_MS);

  let buffer = Buffer.alloc(0);
  let fragOpcode = 0;
  let fragChunks = [];

  function handleWsBinaryFrame(payload) {
    if (!client.cryptoReady) {
      const hs = processClientHandshake(payload);
      if (!hs) {
        disconnectClient(client);
        return;
      }
      if (client.handshakeTimer) {
        clearTimeout(client.handshakeTimer);
        client.handshakeTimer = null;
      }
      client.crypto = hs.sessionCrypto;
      client.cryptoReady = true;
      clients.add(client);
      sessionsById.set(client.sessionId, client);

      try {
        const serverHello = buildWsServerHello(hs.serverNonce, hs.serverPubRaw);
        socket.write(encodeFrame(0x2, serverHello));
        client.sendJSON({
          type: 'welcome',
          peerId: client.id,
          sid: client.sessionId
        });
        client.sendJSON({
          type: 'rooms',
          rooms: getRoomList()
        });
      } catch (e) {
        disconnectClient(client);
      }
      return;
    }

    if (!handleDecryptedEnvelope(client, payload)) {
      disconnectClient(client);
    }
  }

  function processBuffer() {
    while (buffer.length >= 2) {
      const b0 = buffer[0];
      const b1 = buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;

      if (len === 126) {
        if (buffer.length < 4) return;
        len = buffer.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (buffer.length < 10) return;
        len = Number(buffer.readBigUInt64BE(2));
        offset = 10;
      }

      const maxAllowed = client.cryptoReady ? MAX_FRAME_BYTES : MAX_HANDSHAKE_BYTES;
      if (len > maxAllowed) {
        disconnectClient(client);
        return;
      }

      const maskLen = masked ? 4 : 0;
      if (buffer.length < offset + maskLen + len) return;

      const payload = Buffer.allocUnsafe(len);
      if (masked) {
        const mask = [buffer[offset], buffer[offset + 1], buffer[offset + 2], buffer[offset + 3]];
        const start = offset + 4;
        for (let i = 0; i < len; i++) {
          payload[i] = buffer[start + i] ^ mask[i & 3];
        }
      } else {
        buffer.copy(payload, 0, offset, offset + len);
      }

      buffer = buffer.subarray(offset + maskLen + len);
      client.markAlive();

      if (opcode === 0x8) {
        disconnectClient(client);
        return;
      } else if (opcode === 0x9) {
        try { socket.write(encodeFrame(0xA, payload)); } catch (e) {}
      } else if (opcode === 0xA) {
        // Pong already marked client alive
      } else if (opcode === 0x0) {
        if (fragOpcode) {
          fragChunks.push(payload);
          if (fin) {
            const full = Buffer.concat(fragChunks);
            const op = fragOpcode;
            fragOpcode = 0;
            fragChunks = [];
            if (op === 0x2) handleWsBinaryFrame(full);
            else {
              disconnectClient(client);
              return;
            }
          }
        }
      } else if (opcode === 0x2) {
        if (fin) {
          handleWsBinaryFrame(payload);
        } else {
          fragOpcode = opcode;
          fragChunks = [payload];
        }
      } else if (opcode === 0x1) {
        // Reject unencrypted text frames
        disconnectClient(client);
        return;
      }
    }
  }

  socket.on('data', (chunk) => {
    buffer = buffer.length ? Buffer.concat([buffer, chunk]) : chunk;
    processBuffer();
  });

  if (head && head.length > 0) {
    buffer = head;
    processBuffer();
  }
});

// Keep WebSockets alive behind proxies & clean up dead WS / HTTP polling clients
setInterval(() => {
  const now = Date.now();
  for (const c of Array.from(clients)) {
    if (c.transport === 'http') {
      if (!c.pollRes && (now - c.lastSeen) > HTTP_IDLE_TIMEOUT_MS) {
        disconnectClient(c);
      }
      continue;
    }
    if (!c.cryptoReady) continue;
    if (c.missedPings >= MAX_MISSED_PINGS) {
      disconnectClient(c);
      continue;
    }
    c.missedPings++;
    c.ping();
  }
}, HEARTBEAT_MS);

process.on('uncaughtException', (err) => {
  console.error('Uncaught exception:', err && err.message ? err.message : err);
});
process.on('unhandledRejection', (err) => {
  console.error('Unhandled rejection:', err && err.message ? err.message : err);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Encrypted relay server listening on port ${PORT}`);
  if (latestClientVersion) {
    console.log(`[Version] Loaded saved highest client version: v${latestClientVersion}`);
  }
});
