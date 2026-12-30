const enc = new TextEncoder();

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hmacSha256Hex(secret, payload) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function onRequestPost(context) {
  const { request, env } = context;

  const token = env.DISCORD_TOKEN;
  const secret = env.VERIFY_SECRET;
  const allowedGuildId = env.ALLOWED_GUILD_ID;

  if (!token || !secret) {
    return Response.json({ ok: false, error: "Server env missing" }, { status: 500 });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return Response.json({ ok: false, error: "Invalid JSON" }, { status: 400 });
  }

  const guildId = String(body.guild_id || "");
  const userId = String(body.user_id || "");
  const roleId = String(body.role_id || "");
  const removeRoleId = body.remove_role_id ? String(body.remove_role_id) : "";
  const exp = Number(body.exp || 0);
  const sig = String(body.sig || "").toLowerCase();

  if (!guildId || !userId || !roleId || !exp || !sig) {
    return Response.json({ ok: false, error: "Missing parameters" }, { status: 400 });
  }

  if (allowedGuildId && guildId !== String(allowedGuildId)) {
    return Response.json({ ok: false, error: "Guild not allowed" }, { status: 403 });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (exp < nowSec) {
    return Response.json({ ok: false, error: "Link expired" }, { status: 401 });
  }

  const payload = `${guildId}:${userId}:${roleId}:${removeRoleId}:${exp}`;
  const expectedSig = await hmacSha256Hex(secret, payload);
  if (!timingSafeEqualHex(sig, expectedSig)) {
    return Response.json({ ok: false, error: "Invalid signature" }, { status: 401 });
  }

  const headers = {
    Authorization: `Bot ${token}`,
    "Content-Type": "application/json",
  };

  const addRes = await fetch(
    `https://discord.com/api/v10/guilds/${guildId}/members/${userId}/roles/${roleId}`,
    { method: "PUT", headers }
  );

  if (!addRes.ok) {
    const errText = await addRes.text().catch(() => "");
    return Response.json(
      { ok: false, error: `Discord role add failed (${addRes.status}): ${errText}` },
      { status: 502 }
    );
  }

  if (removeRoleId) {
    await fetch(
      `https://discord.com/api/v10/guilds/${guildId}/members/${userId}/roles/${removeRoleId}`,
      { method: "DELETE", headers }
    ).catch(() => {});
  }

  return Response.json({ ok: true });
}
