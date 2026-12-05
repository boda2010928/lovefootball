
const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json"
    }
  });
}

async function hashPassword(password) {
  const data = new TextEncoder().encode(password);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    const url = new URL(request.url);

    try {
      if (url.pathname === "/register" && request.method === "POST") {
        const { name, email, password } = await request.json();

        if (!name || !email || !password || password.length < 8) {
          return response({ error: "بيانات غير صحيحة أو كلمة المرور أقل من 8 أحرف" }, 400);
        }

        const normalizedEmail = email.trim().toLowerCase();
        const existing = await env.DB.prepare(
          "SELECT id FROM users WHERE email = ?"
        ).bind(normalizedEmail).first();

        if (existing) {
          return response({ error: "البريد الإلكتروني مسجل بالفعل" }, 409);
        }

        const passwordHash = await hashPassword(password);

        await env.DB.prepare(
          "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)"
        ).bind(name.trim(), normalizedEmail, passwordHash).run();

        return response({ message: "تم إنشاء الحساب بنجاح" }, 201);
      }

      if (url.pathname === "/login" && request.method === "POST") {
        const { email, password } = await request.json();

        const user = await env.DB.prepare(
          "SELECT id, name, email, password_hash FROM users WHERE email = ?"
        ).bind(String(email || "").trim().toLowerCase()).first();

        if (!user || user.password_hash !== await hashPassword(String(password || ""))) {
          return response({ error: "البريد الإلكتروني أو كلمة المرور غير صحيحة" }, 401);
        }

        const token = crypto.randomUUID() + crypto.randomUUID();

        await env.DB.prepare(
          "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)"
        ).bind(token, user.id, Date.now() + 7 * 86400000).run();

        return response({
          message: "تم تسجيل الدخول",
          token,
          user: { id: user.id, name: user.name, email: user.email }
        });
      }

      if (url.pathname === "/logout" && request.method === "POST") {
        const token = request.headers.get("Authorization")?.replace("Bearer ", "");

        if (token) {
          await env.DB.prepare(
            "DELETE FROM sessions WHERE token = ?"
          ).bind(token).run();
        }

        return response({ message: "تم تسجيل الخروج" });
      }

      if (url.pathname === "/comments" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT comments.id, comments.content, comments.created_at, users.name FROM comments JOIN users ON comments.user_id = users.id ORDER BY comments.id DESC LIMIT 100"
        ).all();

        return response(result.results);
      }

      if (url.pathname === "/comments" && request.method === "POST") {
        const token = request.headers.get("Authorization")?.replace("Bearer ", "");
        const session = await env.DB.prepare(
          "SELECT user_id FROM sessions WHERE token = ? AND expires_at > ?"
        ).bind(token || "", Date.now()).first();

        if (!session) {
          return response({ error: "سجل الدخول أولاً" }, 401);
        }

        const { content } = await request.json();

        if (!content || content.trim().length > 1000) {
          return response({ error: "التعليق فارغ أو طويل جداً" }, 400);
        }

        await env.DB.prepare(
          "INSERT INTO comments (user_id, content, created_at) VALUES (?, ?, ?)"
        ).bind(session.user_id, content.trim(), new Date().toISOString()).run();

        return response({ message: "تم نشر التعليق" }, 201);
      }

      return response({ error: "Not Found" }, 404);

    } catch (error) {
      return response({ error: "حدث خطأ في الخادم" }, 500);
    }
  }
};
