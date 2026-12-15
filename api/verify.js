const { createHash } = require("node:crypto");

const hashKey = (value) => createHash("sha256").update(value.trim().toUpperCase()).digest("hex");

async function supabase(path, options = {}) {
  const url = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !serviceKey) throw new Error("Server database configuration is missing.");
  return fetch(url.replace(/\/$/, "") + "/rest/v1/" + path, {
    ...options,
    headers: {
      apikey: serviceKey,
      Authorization: "Bearer " + serviceKey,
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });
  try {
    const key = typeof req.body?.key === "string" ? req.body.key.trim() : "";
    if (!key || key.length > 100) return res.status(400).json({ valid: false, error: "Enter a valid access key." });

    const lookup = await supabase("access_keys?key_hash=eq." + encodeURIComponent(hashKey(key)) + "&select=id,plan_days,activated_at,expires_at,revoked_at&limit=1");
    if (!lookup.ok) throw new Error("Database lookup failed.");
    const rows = await lookup.json();
    if (!rows.length) return res.status(200).json({ valid: false, error: "Key not found." });

    const record = rows[0];
    if (record.revoked_at) return res.status(200).json({ valid: false, error: "This key has been revoked." });

    const now = new Date();
    let expiresAt = record.expires_at;
    if (!record.activated_at) {
      expiresAt = new Date(now.getTime() + Number(record.plan_days) * 86400000).toISOString();
      const update = await supabase("access_keys?id=eq." + encodeURIComponent(record.id) + "&activated_at=is.null&revoked_at=is.null", {
        method: "PATCH",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ activated_at: now.toISOString(), expires_at: expiresAt })
      });
      if (!update.ok) throw new Error("Could not activate key.");
    } else if (new Date(expiresAt).getTime() <= now.getTime()) {
      return res.status(200).json({ valid: false, error: "This key has expired." });
    }

    return res.status(200).json({ valid: true, message: "Key is active.", expires_at: expiresAt, plan_days: record.plan_days });
  } catch (error) {
    console.error("Key verification error:", error.message);
    return res.status(500).json({ valid: false, error: "Verification is temporarily unavailable." });
  }
};