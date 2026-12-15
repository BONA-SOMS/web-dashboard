const { createHash, randomBytes } = require("node:crypto");
const hashKey = (value) => createHash("sha256").update(value.trim().toUpperCase()).digest("hex");

async function db(path, options = {}) {
  const url = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !serviceKey) throw new Error("Server database configuration is missing.");
  return fetch(url.replace(/\/$/, "") + "/rest/v1/" + path, {
    ...options,
    headers: { apikey: serviceKey, Authorization: "Bearer " + serviceKey, "Content-Type": "application/json", ...(options.headers || {}) }
  });
}
function authorized(req) {
  const expected = process.env.ADMIN_SECRET;
  const supplied = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  return Boolean(expected && supplied && supplied.length === expected.length &&
    require("node:crypto").timingSafeEqual(Buffer.from(supplied), Buffer.from(expected)));
}
function makeKey() {
  const hex = randomBytes(12).toString("hex").toUpperCase();
  return "BONA-" + hex.match(/.{1,6}/g).join("-");
}
module.exports = async function handler(req, res) {
  if (!authorized(req)) return res.status(401).json({ error: "Unauthorized" });
  try {
    if (req.method === "GET") {
      const r = await db("access_keys?select=id,plan_days,created_at,activated_at,expires_at,revoked_at&order=created_at.desc&limit=100");
      if (!r.ok) throw new Error("Could not load keys.");
      return res.status(200).json(await r.json());
    }
    if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });
    const action = req.body?.action;
    if (action === "create") {
      const days = Number(req.body?.plan_days);
      if (![365, 730].includes(days)) return res.status(400).json({ error: "plan_days must be 365 or 730." });
      const key = makeKey();
      const r = await db("access_keys", {
        method: "POST",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ key_hash: hashKey(key), plan_days: days })
      });
      if (!r.ok) throw new Error("Could not create key.");
      // Plaintext key is returned only once. The database stores only its SHA-256 hash.
      return res.status(201).json({ key, plan_days: days, note: "Copy this key now. It cannot be retrieved later." });
    }
    if (action === "revoke") {
      const id = String(req.body?.id || "");
      if (!/^[0-9a-f-]{36}$/i.test(id)) return res.status(400).json({ error: "Invalid key ID." });
      const r = await db("access_keys?id=eq." + encodeURIComponent(id) + "&revoked_at=is.null", {
        method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ revoked_at: new Date().toISOString() })
      });
      if (!r.ok) throw new Error("Could not revoke key.");
      return res.status(200).json({ success: true });
    }
    return res.status(400).json({ error: "Unknown action." });
  } catch (error) {
    console.error("Admin key API error:", error.message);
    return res.status(500).json({ error: "Admin service is temporarily unavailable." });
  }
};