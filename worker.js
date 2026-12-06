
const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json; charset=UTF-8"
    }
  });
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 120000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function toHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function fromHex(hex) {
  return new Uint8Array(
    hex.match(/.{2}/g).map(x => parseInt(x, 16))
  );
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/api/, "");

    try {
      if (path === "/register" && request.method === "POST") {
        const { name, email, password } = await request.json();

        if (!email || !password || password.length < 8) {
          return response({ error: "اكتب البريد وكلمة مرور من 8 أحرف على الأقل" }, 400);
        }

        const normalizedEmail = email.trim().toLowerCase();
        const userName = String(name || normalizedEmail.split("@")[0]).trim();

        const existing = await env.DB.prepare(
          "SELECT id FROM users WHERE email = ?"
        ).bind(normalizedEmail).first();

        if (existing) {
          return response({ error: "البريد الإلكتروني مسجل بالفعل" }, 409);
        }

        const salt = crypto.getRandomValues(new Uint8Array(16));
        const hash = await hashPassword(password, salt);
        const storedHash = toHex(salt) + ":" + hash;

        await env.DB.prepare(
          "INSERT INTO users (name, email, password, password_hash) VALUES (?, ?, ?, ?)"
        ).bind(userName, normalizedEmail, "", storedHash).run();

        return response({ message: "تم إنشاء الحساب بنجاح" }, 201);
      }

      if (path === "/login" && request.method === "POST") {
        const { email, password } = await request.json();

        const user = await env.DB.prepare(
          "SELECT id, name, email, password, password_hash FROM users WHERE email = ?"
        ).bind(String(email || "").trim().toLowerCase()).first();

        if (!user || !password) {
          return response({ error: "البريد الإلكتروني أو كلمة المرور غير صحيحة" }, 401);
        }

        let valid = false;

        if (user.password_hash && user.password_hash.includes(":")) {
          const [saltHex, savedHash] = user.password_hash.split(":");
          const calculated = await hashPassword(password, fromHex(saltHex));
          valid = calculated === savedHash;
        } else if (user.password) {
          valid = user.password === password;
        }

        if (!valid) {
          return response({ error: "البريد الإلكتروني أو كلمة المرور غير صحيحة" }, 401);
        }

        const token = crypto.randomUUID() + crypto.randomUUID();
        const expires = new Date(Date.now() + 7 * 86400000).toISOString();

        await env.DB.prepare(
          "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)"
        ).bind(token, user.id, expires).run();

        return response({
          message: "تم تسجيل الدخول",
          token,
          user: {
            id: user.id,
            name: user.name,
            email: user.email
          }
        });
      }

      if (path === "/logout" && request.method === "POST") {
        const data = await request.json();
        const token = request.headers.get("Authorization")?.replace("Bearer ", "") || data.token;

        if (token) {
          await env.DB.prepare(
            "DELETE FROM sessions WHERE token = ?"
          ).bind(token).run();
        }

        return response({ message: "تم تسجيل الخروج" });
      }

      if (path === "/comments" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT comments.id, comments.content, comments.created_at, users.name FROM comments JOIN users ON comments.user_id = users.id ORDER BY comments.id DESC LIMIT 100"
        ).all();

        return response(result.results);
      }

      if (path === "/comments" && request.method === "POST") {
        const data = await request.json();
        const token = request.headers.get("Authorization")?.replace("Bearer ", "") || data.token;

        const session = await env.DB.prepare(
          "SELECT user_id FROM sessions WHERE token = ? AND expires_at > ?"
        ).bind(token || "", new Date().toISOString()).first();

        if (!session) {
          return response({ error: "سجل الدخول أولاً" }, 401);
        }

        const content = String(data.content || "").trim();

        if (!content || content.length > 1000) {
          return response({ error: "التعليق فارغ أو طويل جداً" }, 400);
        }

        await env.DB.prepare(
          "INSERT INTO comments (user_id, content, created_at) VALUES (?, ?, ?)"
        ).bind(session.user_id, content, new Date().toISOString()).run();

        return response({ message: "تم نشر التعليق" }, 201);
      }
if (!url.pathname.startsWith("/api/")) {
  return env.ASSETS.fetch(request);
}
return response({ error: "الرابط غير موجود" }, 404);
    

    } catch (error) {
      return response({ error: "حدث خطأ في الخادم: " + error.message }, 500);
    }
  }
};
