const http = require("http");
const WebSocket = require("ws");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;

// RAM only:
// - no plaintext
// - no keys
// - no persistent user database
// - offline queue stores encrypted containers only, temporarily
const onlineUsers = new Map(); // userId -> { ws, publicKey, authHash, connectedAt, lastSeen }
const offlineQueues = new Map(); // userId -> encrypted packets[]

const OFFLINE_TTL_MS = Number(process.env.OFFLINE_TTL_MS || 1000 * 60 * 60 * 24); // 24h
const MAX_OFFLINE_PER_USER = Number(process.env.MAX_OFFLINE_PER_USER || 100);

function sha256(value) {
  return crypto.createHash("sha256").update(String(value || "")).digest("hex");
}

function safeParse(raw) {
  try {
    return JSON.parse(raw.toString());
  } catch (_) {
    return null;
  }
}

function send(ws, data) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;

  try {
    ws.send(JSON.stringify(data));
    return true;
  } catch (_) {
    return false;
  }
}

function publicUser(id, user) {
  return {
    id,
    publicKey: user.publicKey,
    online: true,
    connectedAt: user.connectedAt,
    lastSeen: user.lastSeen,
  };
}

function findUsers(query) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) return [];

  return [...onlineUsers.entries()]
    .filter(([id]) => id.toLowerCase().includes(q))
    .slice(0, 20)
    .map(([id, user]) => publicUser(id, user));
}

function cleanQueue(userId) {
  const queue = offlineQueues.get(userId) || [];
  const cutoff = Date.now() - OFFLINE_TTL_MS;
  const fresh = queue.filter((item) => (item.queuedAt || 0) >= cutoff);

  if (fresh.length > MAX_OFFLINE_PER_USER) {
    fresh.splice(0, fresh.length - MAX_OFFLINE_PER_USER);
  }

  if (fresh.length === 0) {
    offlineQueues.delete(userId);
  } else {
    offlineQueues.set(userId, fresh);
  }

  return fresh;
}

function queueOffline(to, packet) {
  const clean = cleanQueue(to);

  clean.push({
    ...packet,
    queuedAt: Date.now(),
    offlineQueued: true,
  });

  while (clean.length > MAX_OFFLINE_PER_USER) {
    clean.shift();
  }

  offlineQueues.set(to, clean);
}

function deliverOffline(userId) {
  const user = onlineUsers.get(userId);
  if (!user) return;

  const queue = cleanQueue(userId);
  if (queue.length === 0) return;

  for (const packet of queue) {
    send(user.ws, {
      ...packet,
      offlineDelivery: true,
    });
  }

  // Delete after sending. Client still stores locally.
  offlineQueues.delete(userId);

  send(user.ws, {
    type: "offline_delivered",
    count: queue.length,
    serverTime: Date.now(),
  });
}

function register(ws, data) {
  const id = String(data.id || "").trim();
  const publicKey = String(data.publicKey || "").trim();
  const authToken = String(data.authToken || "").trim();

  if (!id || !publicKey || !authToken) {
    send(ws, {
      type: "auth_error",
      message: "Missing id, publicKey or authToken",
    });
    return null;
  }

  const authHash = sha256(authToken);
  const existing = onlineUsers.get(id);

  if (existing && existing.authHash !== authHash) {
    send(ws, {
      type: "auth_error",
      message: "This username is already online on another device",
    });
    return null;
  }

  if (existing && existing.ws !== ws) {
    try {
      existing.ws.close(4000, "replaced by new connection");
    } catch (_) {}
  }

  const timestamp = Date.now();

  onlineUsers.set(id, {
    ws,
    publicKey,
    authHash,
    connectedAt: existing?.connectedAt || timestamp,
    lastSeen: timestamp,
  });

  ws.isAlive = true;
  ws.userId = id;

  send(ws, {
    type: "registered",
    id,
    serverTime: timestamp,
    privateDiscovery: true,
    offlineQueue: true,
  });

  // Deliver encrypted offline containers after register.
  deliverOffline(id);

  return id;
}

function relayDirect(senderId, ws, data) {
  const to = String(data.to || "").trim();

  if (!to) {
    send(ws, {
      type: "error",
      message: "Missing recipient",
      clientMessageId: data.id || null,
    });
    return;
  }

  const sender = onlineUsers.get(senderId);
  const receiver = onlineUsers.get(to);

  const packet = {
    ...data,
    type: "message",
    from: senderId,
    to,
    senderPublicKey: sender?.publicKey || null,
    createdAt: data.createdAt || new Date().toISOString(),
  };

  let delivered = false;

  if (receiver) {
    delivered = send(receiver.ws, packet);
  }

  if (!delivered) {
    // Store encrypted container only. Server cannot decrypt it.
    queueOffline(to, packet);
  }

  send(ws, {
    type: "server_ack",
    messageId: data.id || null,
    originalType: data.type,
    to,
    deliveredToSocket: delivered,
    queuedOffline: !delivered,
    serverTime: Date.now(),
  });
}

function relayGroup(senderId, ws, data) {
  const sender = onlineUsers.get(senderId);

  const recipients = Array.isArray(data.recipients)
    ? data.recipients.map((x) => String(x).trim()).filter(Boolean)
    : [];

  const containers = data.containers && typeof data.containers === "object"
    ? data.containers
    : {};

  const groupId = String(data.groupId || "").trim();
  const groupName = String(data.groupName || "Group").trim();

  if (!groupId || recipients.length === 0) {
    send(ws, {
      type: "error",
      message: "Missing groupId or recipients",
      clientMessageId: data.id || null,
    });
    return;
  }

  const delivered = {};
  const queued = {};

  for (const recipient of recipients) {
    if (recipient === senderId) continue;

    const receiver = onlineUsers.get(recipient);
    const container = containers[recipient];

    if (!container) {
      delivered[recipient] = false;
      queued[recipient] = false;
      continue;
    }

    const packet = {
      type: "message",
      id: data.id || crypto.randomBytes(12).toString("hex"),
      from: senderId,
      to: recipient,
      senderPublicKey: sender?.publicKey || null,
      groupId,
      groupName,
      groupMembers: recipients,
      kind: data.kind || "text",
      sessionId: data.sessionId,
      container,
      createdAt: data.createdAt || new Date().toISOString(),
    };

    let ok = false;

    if (receiver) {
      ok = send(receiver.ws, packet);
    }

    delivered[recipient] = ok;

    if (!ok) {
      queueOffline(recipient, packet);
      queued[recipient] = true;
    } else {
      queued[recipient] = false;
    }
  }

  send(ws, {
    type: "server_ack",
    messageId: data.id || null,
    originalType: "group_message",
    groupId,
    delivered,
    queuedOffline: queued,
    serverTime: Date.now(),
  });
}

const httpServer = http.createServer((req, res) => {
  if (req.url === "/health") {
    let queued = 0;
    for (const q of offlineQueues.values()) queued += q.length;

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      ok: true,
      mode: "private-relay-with-encrypted-offline-queue",
      online: onlineUsers.size,
      offlineQueuedContainers: queued,
      exposesOnlineUserList: false,
      supportsGroups: true,
      storesPlaintext: false,
      storesKeys: false,
      storesEncryptedContainersTemporarily: true,
      storesUserDataOnDisk: false,
      offlineTtlMs: OFFLINE_TTL_MS,
      maxOfflinePerUser: MAX_OFFLINE_PER_USER,
    }));
    return;
  }

  res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("Secure Chat private relay server with encrypted offline queue is running");
});

const wss = new WebSocket.Server({ server: httpServer });

wss.on("connection", (ws) => {
  let userId = null;
  ws.isAlive = true;

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("message", (raw) => {
    const data = safeParse(raw);

    if (!data || typeof data !== "object") {
      send(ws, {
        type: "error",
        message: "Invalid JSON",
      });
      return;
    }

    if (data.type === "client_ping") {
      send(ws, {
        type: "server_pong",
        serverTime: Date.now(),
      });
      return;
    }

    if (data.type === "register") {
      userId = register(ws, data);
      return;
    }

    if (!userId) {
      send(ws, {
        type: "auth_error",
        message: "Register first",
      });
      return;
    }

    const current = onlineUsers.get(userId);
    if (current) {
      current.lastSeen = Date.now();
      onlineUsers.set(userId, current);
    }

    if (data.type === "users") {
      // Privacy: do not expose everyone.
      send(ws, {
        type: "users",
        users: [],
        privateMode: true,
      });
      return;
    }

    if (data.type === "find_user") {
      send(ws, {
        type: "users",
        users: findUsers(data.query || data.id),
        privateMode: true,
      });
      return;
    }

    if (data.type === "fetch_offline") {
      deliverOffline(userId);
      return;
    }

    if (data.type === "group_message") {
      relayGroup(userId, ws, data);
      return;
    }

    if (
      data.type === "message" ||
      data.type === "typing" ||
      data.type === "read" ||
      data.type === "session_start" ||
      data.type === "session_end" ||
      data.type === "message_deleted"
    ) {
      relayDirect(userId, ws, data);
      return;
    }

    send(ws, {
      type: "error",
      message: `Unknown type: ${data.type}`,
    });
  });

  ws.on("close", () => {
    if (!userId) return;

    const current = onlineUsers.get(userId);

    if (current && current.ws === ws) {
      onlineUsers.delete(userId);
    }
  });

  ws.on("error", () => {
    try {
      ws.close();
    } catch (_) {}
  });
});

setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      const id = ws.userId;
      if (id) {
        const current = onlineUsers.get(id);
        if (current && current.ws === ws) {
          onlineUsers.delete(id);
        }
      }

      try {
        ws.terminate();
      } catch (_) {}
      continue;
    }

    ws.isAlive = false;

    try {
      ws.ping();
    } catch (_) {}
  }

  // Cleanup expired encrypted offline containers.
  for (const userId of offlineQueues.keys()) {
    cleanQueue(userId);
  }
}, 30000);

httpServer.listen(PORT, () => {
  console.log(`Secure Chat private relay + encrypted offline queue running on :${PORT}`);
});
