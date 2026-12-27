// GTB social moderation edge function.
// - admin_login: checks the admin password (secret ADMIN_PASSWORD) and returns a signed, expiring token.
// - admin_list / admin_delete: need a valid admin token. Can read and delete any comment, like, favorite, comment-like.
// - user_delete_comment: a student may delete only a comment whose stored authorUid matches their uid.
// The password is never stored in code. Only the Supabase secrets ADMIN_PASSWORD and ADMIN_TOKEN_SECRET are used.

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const ADMIN_PASSWORD = Deno.env.get("ADMIN_PASSWORD") ?? "";
const TOKEN_SECRET = Deno.env.get("ADMIN_TOKEN_SECRET") ?? "";
const TOKEN_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

const COMMENT_TABLES: Record<string, string> = {
  book: "book_comments",
  media: "media_comments",
  announcement: "announcement_comments",
};

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS, "Content-Type": "application/json" },
  });
}

async function sha256(text: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

// Constant-time comparison of two strings (compares their SHA-256 digests).
async function safeEqual(a: string, b: string): Promise<boolean> {
  const x = await sha256(a);
  const y = await sha256(b);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

async function hmacHex(message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(TOKEN_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function issueToken(): Promise<{ token: string; expiresAt: number }> {
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  const payload = `admin.${expiresAt}`;
  return { token: `${payload}.${await hmacHex(payload)}`, expiresAt };
}

async function verifyToken(token: unknown): Promise<boolean> {
  if (typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "admin") return false;
  const expiresAt = Number(parts[1]);
  if (!Number.isFinite(expiresAt) || expiresAt < Date.now()) return false;
  return safeEqual(parts[2], await hmacHex(`admin.${parts[1]}`));
}

async function rest(path: string, init: RequestInit = {}): Promise<{ ok: boolean; status: number; data: any }> {
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, {
    ...init,
    headers: {
      apikey: SERVICE_KEY,
      Authorization: `Bearer ${SERVICE_KEY}`,
      "Content-Type": "application/json",
      ...(init.headers ?? {}),
    },
  });
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { ok: res.ok, status: res.status, data };
}

const enc = (v: string) => encodeURIComponent(v);

// Records a tombstone so every client hides this comment (Firebase copy is left as-is).
async function tombstone(id: string, type: string): Promise<void> {
  await rest("gtb_removed_comments?on_conflict=id", {
    method: "POST",
    headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
    body: JSON.stringify([{ id, content_type: type }]) as any,
  });
}

function cleanId(v: unknown, max = 200): string {
  return typeof v === "string" ? v.slice(0, max) : "";
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
  if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);
  if (!SUPABASE_URL || !SERVICE_KEY || !ADMIN_PASSWORD || !TOKEN_SECRET) {
    return json({ error: "server_not_configured" }, 500);
  }

  let body: any;
  try {
    body = await req.json();
  } catch {
    return json({ error: "bad_json" }, 400);
  }
  const action = String(body?.action ?? "");

  // ---- Admin login ----
  if (action === "admin_login") {
    const pw = typeof body.password === "string" ? body.password : "";
    if (!pw || !(await safeEqual(pw, ADMIN_PASSWORD))) {
      return json({ error: "invalid_password" }, 401);
    }
    return json(await issueToken());
  }

  // ---- Student deletes own comment ----
  if (action === "user_delete_comment") {
    const table = COMMENT_TABLES[String(body.type ?? "")];
    const id = cleanId(body.id);
    const uid = cleanId(body.uid, 128);
    if (!table || !id || !uid) return json({ error: "bad_request" }, 400);
    const row = await rest(`${table}?id=eq.${enc(id)}&select=id,data`);
    if (!row.ok || !Array.isArray(row.data) || row.data.length === 0) {
      return json({ error: "not_found_or_not_owner" }, 404);
    }
    if (String(row.data[0]?.data?.authorUid ?? "") !== uid) {
      return json({ error: "not_owner" }, 403);
    }
    await rest(`gtb_comment_likes?comment_type=eq.${enc(String(body.type))}&comment_id=eq.${enc(id)}`, { method: "DELETE" });
    const del = await rest(`${table}?id=eq.${enc(id)}`, { method: "DELETE", headers: { Prefer: "return=minimal" } });
    await tombstone(id, String(body.type));
    return json({ ok: del.ok });
  }

  // ---- Everything below needs an admin token ----
  if (!(await verifyToken(body.token))) return json({ error: "unauthorized" }, 401);

  if (action === "admin_list") {
    const kind = String(body.kind ?? "");
    const limit = Math.min(Math.max(Number(body.limit) || 100, 1), 300);
    if (kind === "comments") {
      const table = COMMENT_TABLES[String(body.type ?? "")];
      if (!table) return json({ error: "bad_request" }, 400);
      const r = await rest(`${table}?select=id,data,created_at&order=created_at.desc&limit=${limit}`);
      return json({ rows: r.data ?? [] });
    }
    if (kind === "likes" || kind === "favorites") {
      const table = kind === "likes" ? "gtb_likes" : "gtb_favorites";
      const r = await rest(`${table}?select=user_uid,item_type,item_id,created_at&order=created_at.desc&limit=${limit}`);
      return json({ rows: r.data ?? [] });
    }
    return json({ error: "bad_request" }, 400);
  }

  if (action === "admin_delete") {
    const kind = String(body.kind ?? "");
    if (kind === "comment") {
      const table = COMMENT_TABLES[String(body.type ?? "")];
      const id = cleanId(body.id);
      if (!table || !id) return json({ error: "bad_request" }, 400);
      await rest(`gtb_comment_likes?comment_type=eq.${enc(String(body.type))}&comment_id=eq.${enc(id)}`, { method: "DELETE" });
      const del = await rest(`${table}?id=eq.${enc(id)}`, { method: "DELETE", headers: { Prefer: "return=minimal" } });
      await tombstone(id, String(body.type));
      return json({ ok: del.ok });
    }
    if (kind === "like" || kind === "favorite") {
      const table = kind === "like" ? "gtb_likes" : "gtb_favorites";
      const uid = cleanId(body.user_uid, 128);
      const itemType = cleanId(body.item_type, 40);
      const itemId = cleanId(body.item_id);
      if (!uid || !itemType || !itemId) return json({ error: "bad_request" }, 400);
      const del = await rest(
        `${table}?user_uid=eq.${enc(uid)}&item_type=eq.${enc(itemType)}&item_id=eq.${enc(itemId)}`,
        { method: "DELETE", headers: { Prefer: "return=minimal" } },
      );
      return json({ ok: del.ok });
    }
    return json({ error: "bad_request" }, 400);
  }

  return json({ error: "unknown_action" }, 400);
});
