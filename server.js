const http = require("http");
const https = require("https");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 3000);
const PLAYFAB_TITLE_ID = (process.env.PLAYFAB_TITLE_ID || "").trim();
const PLAYFAB_SECRET_KEY = (process.env.PLAYFAB_SECRET_KEY || "").trim();
const LARK_HMAC_SECRET = (process.env.LARK_HMAC_SECRET || "").trim();
const REQUIRED_APK_HASH = (process.env.REQUIRED_APK_HASH || "").trim().toLowerCase();

const ipLoginWindows = new Map();
const ipCreateWindows = new Map();

function checkRateLimit(map, ip, maxCount, windowMs) {
  const now = Date.now();
  let arr = map.get(ip) || [];
  arr = arr.filter((t) => now - t < windowMs);
  if (arr.length >= maxCount) {
    map.set(ip, arr);
    return false;
  }
  arr.push(now);
  map.set(ip, arr);
  return true;
}

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.length > 0) return fwd.split(",")[0].trim();
  return req.socket?.remoteAddress || "unknown";
}

function playfabServerPost(endpoint, bodyObj) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(bodyObj);
    const req = https.request(
      {
        hostname: `${PLAYFAB_TITLE_ID}.playfabapi.com`,
        path: endpoint,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(payload),
          "X-SecretKey": PLAYFAB_SECRET_KEY,
        },
        timeout: 15000,
      },
      (res) => {
        let raw = "";
        res.on("data", (chunk) => (raw += chunk));
        res.on("end", () => {
          try {
            resolve({ status: res.statusCode || 500, json: JSON.parse(raw) });
          } catch {
            resolve({ status: res.statusCode || 500, json: { errorMessage: raw } });
          }
        });
      }
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error("PlayFab timeout")));
    req.write(payload);
    req.end();
  });
}

function sendJson(res, statusCode, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(statusCode, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
  } catch {
    return false;
  }
}

const server = http.createServer(async (req, res) => {
  if (req.method === "GET" && (req.url === "/" || req.url === "/healthz")) {
    return sendJson(res, 200, { status: "ok" });
  }

  if (req.method !== "POST" || req.url !== "/auth/login") {
    return sendJson(res, 404, { ok: false, error: "Not found" });
  }

  if (!PLAYFAB_TITLE_ID || !PLAYFAB_SECRET_KEY || !LARK_HMAC_SECRET) {
    return sendJson(res, 500, { ok: false, error: "Server misconfigured" });
  }

  const ip = getClientIp(req);
  if (!checkRateLimit(ipLoginWindows, ip, 12, 10 * 60 * 1000)) {
    return sendJson(res, 429, { ok: false, error: "Too many login requests" });
  }

  let rawBody = "";
  for await (const chunk of req) {
    rawBody += chunk;
    if (rawBody.length > 8192) return sendJson(res, 413, { ok: false, error: "Payload too large" });
  }

  let data;
  try {
    data = JSON.parse(rawBody || "{}");
  } catch {
    return sendJson(res, 400, { ok: false, error: "Invalid JSON" });
  }

  const deviceId = typeof data.deviceId === "string" ? data.deviceId.trim() : "";
  const ts = Number(data.ts || 0);
  const apkHash = typeof data.apkHash === "string" ? data.apkHash.trim().toLowerCase() : "";
  const platform = typeof data.platform === "string" ? data.platform.trim().toLowerCase() : "android";
  const sig = typeof data.sig === "string" ? data.sig.trim().toLowerCase() : "";

  if (deviceId.length < 6 || deviceId.length > 128) {
    return sendJson(res, 400, { ok: false, error: "Invalid deviceId" });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300) {
    return sendJson(res, 403, { ok: false, error: "Expired timestamp" });
  }

  const expectedSig = crypto
    .createHmac("sha256", LARK_HMAC_SECRET)
    .update(`${deviceId}|${ts}|${apkHash}|${platform}`)
    .digest("hex");

  if (!timingSafeEqualHex(sig, expectedSig)) {
    return sendJson(res, 403, { ok: false, error: "Unauthorized client" });
  }

  if (platform === "android" && REQUIRED_APK_HASH && apkHash !== REQUIRED_APK_HASH) {
    return sendJson(res, 403, { ok: false, error: "Invalid APK signature" });
  }

  try {
    let pf = await playfabServerPost("/Server/LoginWithServerCustomId", {
      ServerCustomId: deviceId,
      CreateAccount: false,
    });

    let createdNew = false;
    if (pf.status !== 200 && pf.json?.error === "AccountNotFound") {
      if (!checkRateLimit(ipCreateWindows, ip, 3, 60 * 60 * 1000)) {
        return sendJson(res, 429, { ok: false, error: "Account creation rate limit reached" });
      }
      pf = await playfabServerPost("/Server/LoginWithServerCustomId", {
        ServerCustomId: deviceId,
        CreateAccount: true,
      });
      createdNew = true;
    }

    if (pf.status === 200 && pf.json?.data) {
      const d = pf.json.data;
      return sendJson(res, 200, {
        ok: true,
        playFabId: d.PlayFabId || "",
        sessionTicket: d.SessionTicket || "",
        entityToken: d.EntityToken?.EntityToken || "",
        entityId: d.EntityToken?.Entity?.Id || "",
        entityType: d.EntityToken?.Entity?.Type || "title_player_account",
        newlyCreated: Boolean(d.NewlyCreated || createdNew),
      });
    }

    const errMsg = pf.json?.errorMessage || "PlayFab login failed";
    return sendJson(res, pf.status || 403, {
      ok: false,
      banned: pf.json?.error === "AccountBanned" || errMsg.includes("banned"),
      errorCode: pf.json?.error || "LoginFailed",
      errorMessage: errMsg,
      errorDetails: pf.json?.errorDetails || null,
    });
  } catch (err) {
    console.error("[lark-auth-proxy] error:", err?.message || err);
    return sendJson(res, 502, { ok: false, error: "Upstream auth error" });
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[lark-auth-proxy] listening on port ${PORT}`);
});
