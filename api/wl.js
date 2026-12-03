// The Uncommons — simple whitelist API (Vercel serverless function, no dependencies)
// Actions: /api/wl?action=config | submit (POST) | list (admin)
const crypto = require("crypto");
const ENV = process.env;

const REDIS_URL = ENV.UPSTASH_REDIS_REST_URL || ENV.KV_REST_API_URL;
const REDIS_TOKEN = ENV.UPSTASH_REDIS_REST_TOKEN || ENV.KV_REST_API_TOKEN;
const TARGET = (ENV.TARGET_USERNAME || "theuncommonsnft")
  .replace("@", "")
  .trim();
const tid = String(ENV.TWEET_ID || "");
const TWEET_ID =
  (tid.match(/status\/(\d+)/) || tid.match(/(\d{6,})/) || [])[1] || "";
const WL_MAX = parseInt(ENV.WL_MAX || "0", 10) || 0;

async function redis(...cmd) {
  const r = await fetch(REDIS_URL, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + REDIS_TOKEN,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(cmd),
  });
  const j = await r.json();
  if (j.error) throw new Error("redis: " + j.error);
  return j.result;
}
function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(obj));
}
const safeEq = (a, b) => {
  const x = crypto.createHash("sha256").update(String(a)).digest();
  const y = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};
async function isClosed() {
  if (ENV.WL_CLOSED === "1") return true;
  if (WL_MAX) return (await redis("SCARD", "wl:addrs")) >= WL_MAX;
  return false;
}

module.exports = async (req, res) => {
  try {
    const q = Object.fromEntries(new URL(req.url, "http://x").searchParams);
    const action = q.action || "";
    let body = req.body;
    if (typeof body === "string") {
      try {
        body = JSON.parse(body);
      } catch (e) {
        body = {};
      }
    }
    body = body || {};

    if (!REDIS_URL || !REDIS_TOKEN)
      return send(res, 503, {
        ready: false,
        error: "Whitelist is not set up yet.",
      });

    if (action === "config") {
      let closed = false;
      try {
        closed = await isClosed();
      } catch (e) {}
      return send(res, 200, {
        ready: true,
        closed,
        target: TARGET,
        tweetId: TWEET_ID,
      });
    }

    /* admin: list everything */
    if (action === "list") {
      if (!ENV.ADMIN_KEY || !q.key || !safeEq(q.key, ENV.ADMIN_KEY))
        return send(res, 401, { error: "Wrong key." });
      const flat = (await redis("HGETALL", "wl:users")) || [];
      const list = [];
      for (let i = 1; i < flat.length; i += 2) {
        try {
          list.push(JSON.parse(flat[i]));
        } catch (e) {}
      }
      list.sort((a, b) => a.t - b.t);
      return send(res, 200, { count: list.length, list });
    }

    if (action === "submit" && req.method === "POST") {
      const o = req.headers.origin;
      if (o) {
        try {
          if (new URL(o).host !== req.headers.host)
            return send(res, 403, { error: "Bad origin." });
        } catch (e) {
          return send(res, 403, { error: "Bad origin." });
        }
      }
      if (body.website) return send(res, 200, { ok: true }); // honeypot
      if (await isClosed())
        return send(res, 403, { error: "The whitelist is closed." });

      const ip =
        String(req.headers["x-forwarded-for"] || "")
          .split(",")[0]
          .trim() || "unknown";
      const rk =
        "rl:" +
        crypto.createHash("sha256").update(ip).digest("hex").slice(0, 16);
      const n = await redis("INCR", rk);
      if (n === 1) await redis("EXPIRE", rk, 3600);
      if (n > 10)
        return send(res, 429, {
          error: "Too many tries. Please wait a while.",
        });

      const handle = String(body.handle || "")
        .trim()
        .replace(/^@/, "");
      const addr = String(body.address || "").trim();
      if (!/^[A-Za-z0-9_]{1,15}$/.test(handle))
        return send(res, 400, {
          error: "Enter your X username (letters, numbers, underscore).",
        });
      if (!/^0x[a-fA-F0-9]{40}$/.test(addr) || /^0x0{40}$/i.test(addr))
        return send(res, 400, {
          error: "Enter a valid wallet address (0x…, 42 characters).",
        });
      const link = String(body.link || "").trim();
      const m = link.match(
        /^https?:\/\/(?:www\.|mobile\.)?(?:x|twitter)\.com\/([A-Za-z0-9_]{1,15})\/status\/(\d{6,25})(?:[\/?#].*)?$/i
      );
      if (!m)
        return send(res, 400, {
          error:
            "Paste the link to your comment on X (looks like x.com/yourname/status/123…).",
        });
      if (m[1].toLowerCase() !== handle.toLowerCase())
        return send(res, 400, {
          error: "That link is not from the X username you entered.",
        });
      if (TWEET_ID && m[2] === TWEET_ID)
        return send(res, 400, {
          error: "That is the original post. Paste the link to YOUR comment.",
        });
      if (body.confirm !== true)
        return send(res, 400, { error: "Please confirm the checkbox." });

      const lower = addr.toLowerCase(),
        hl = handle.toLowerCase(),
        sid = m[2];
      if (!(await redis("SADD", "wl:addrs", lower)))
        return send(res, 409, { error: "This wallet is already on the list." });
      if (!(await redis("SADD", "wl:links", sid))) {
        await redis("SREM", "wl:addrs", lower);
        return send(res, 409, { error: "This comment link was already used." });
      }
      const ok = await redis(
        "HSETNX",
        "wl:users",
        hl,
        JSON.stringify({
          u: handle,
          a: lower,
          l: `https://x.com/${handle}/status/${sid}`,
          t: Date.now(),
        })
      );
      if (!ok) {
        await redis("SREM", "wl:addrs", lower);
        await redis("SREM", "wl:links", sid);
        return send(res, 409, { error: "This X account already applied." });
      }
      return send(res, 200, {
        ok: true,
        address: lower.slice(0, 6) + "…" + lower.slice(-4),
        handle,
      });
    }

    return send(res, 400, { error: "Unknown action" });
  } catch (e) {
    console.error(e);
    return send(res, 500, { error: "Something went wrong. Try again." });
  }
};
