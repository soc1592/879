// Form liên hệ. Mọi yêu cầu khác vẫn do index.js xử lý như cũ.
import app from "./index.js";

const MAX_MESSAGES = 3;              // mỗi IP gửi tối đa bao nhiêu tin
const WINDOW_SECONDS = 24 * 60 * 60;  // trong 24 giờ

// Xóa các dòng đếm đã quá 24 giờ
const cleanLog = (env) =>
  env.DB.prepare("DELETE FROM contact_log WHERE created_at <= ?")
    .bind(Math.floor(Date.now() / 1000) - WINDOW_SECONDS).run();

const json = (message, status) =>
  Response.json({ message }, { status, headers: { "Cache-Control": "no-store" } });

// Đổi ký tự đặc biệt để chữ người lạ nhập vào không chạy được như mã HTML
const escapeHtml = (text) =>
  text.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// Tài khoản đang đăng nhập (đã xác minh email, chưa bị khóa hay xóa), không có thì null
async function currentUser(request, env) {
  const token = (request.headers.get("Cookie") ?? "")
    .match(/(?:^|;\s*)__Host-session=([a-f0-9]{64})/)?.[1];
  if (!token) return null;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const tokenHash = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return env.DB.prepare(
    "SELECT u.username, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.verified = 1 AND u.banned = 0 AND u.deleted_at = 0"
  ).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
}

async function isHuman(token, ip, env) {
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secret: env.TURNSTILE_SECRET, response: token, remoteip: ip })
  });
  return (await res.json()).success === true;
}

async function contact(request, env) {
  // Chỉ nhận yêu cầu gửi từ chính trang web này
  if (request.headers.get("Origin") !== new URL(request.url).origin)
    return json("Yêu cầu không hợp lệ", 403);

  const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";

  // Mỗi IP tối đa 5 lần một phút (đếm riêng, không ảnh hưởng đăng ký)
  const { success } = await env.REGISTER_LIMITER.limit({ key: `lien-he:${ip}` });
  if (!success) return json("Bạn gửi quá nhiều lần, hãy đợi 1 phút", 429);

  // IP đang bị chặn do nhập sai mật khẩu nhiều lần thì không cho gửi
  const blocked = await env.DB.prepare(
    "SELECT 1 FROM ip_fails WHERE ip = ? AND blocked_until > ?"
  ).bind(ip, Math.floor(Date.now() / 1000)).first();
  if (blocked) return json("Mạng của bạn đang bị tạm chặn, hãy thử lại sau", 403);

  const user = await currentUser(request, env);
  if (!user) return json("Bạn cần đăng nhập để gửi lời nhắn", 401);

  let body;
  try {
    body = (await request.json()) ?? {};
  } catch {
    return json("Dữ liệu không hợp lệ", 400);
  }

  const name = String(body.name ?? "").replace(/\s+/g, " ").trim();
  const email = user.email;   // lấy từ tài khoản, không lấy từ form
  const message = String(body.message ?? "").replace(/\r\n/g, "\n").trim();

  if (name.length < 1 || name.length > 50)
    return json("Tên gồm 1-50 ký tự", 400);
  if (message.length < 10 || message.length > 2000)
    return json("Nội dung gồm 10-2000 ký tự", 400);

  if (!(await isHuman(String(body["cf-turnstile-response"] ?? ""), ip, env)))
    return json("Xác minh không thành công, vui lòng thử lại", 403);

  // Thư gửi về email của tài khoản quản trị (lấy trong database)
  const admin = await env.DB.prepare(
    "SELECT email FROM users WHERE is_admin = 1 AND deleted_at = 0 ORDER BY id LIMIT 1"
  ).first();
  if (!admin) return json("Chưa gửi được, vui lòng thử lại sau", 500);

  // Giữ một lượt gửi trước khi gửi thư; không trả về dòng nào nghĩa là đã hết lượt.
  // Gộp đếm và ghi trong một lệnh để bấm liên tục cũng không vượt được.
  await cleanLog(env);
  const time = Math.floor(Date.now() / 1000);
  const turn = await env.DB.prepare(
    `INSERT INTO contact_log (ip, created_at)
     SELECT ?1, ?2 WHERE (SELECT COUNT(*) FROM contact_log WHERE ip = ?1) < ?3
     RETURNING id`
  ).bind(ip, time, MAX_MESSAGES).first();
  if (!turn)
    return json(`Bạn đã gửi đủ ${MAX_MESSAGES} tin trong 24 giờ, hãy thử lại sau`, 429);

  try {
    const res = await fetch(env.MAIL_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        secret: env.MAIL_SECRET,
        to: admin.email,
        subject: `Liên hệ từ website - ${name}`,
        html: `<p><strong>Tên:</strong> ${escapeHtml(name)}</p>
          <p><strong>Tài khoản:</strong> ${escapeHtml(user.username)}</p>
          <p><strong>Email người gửi:</strong> ${escapeHtml(email)}</p>
          <p><strong>Nội dung:</strong></p>
          <p>${escapeHtml(message).replace(/\n/g, "<br>")}</p>`
      })
    });
    if ((await res.json()).ok !== true) throw new Error("Apps Script từ chối");
  } catch (error) {
    console.log("Gửi liên hệ lỗi:", String(error));
    // Gửi không được thì trả lại lượt
    await env.DB.prepare("DELETE FROM contact_log WHERE id = ?").bind(turn.id).run();
    return json("Chưa gửi được, vui lòng thử lại sau", 502);
  }

  return json("Đã gửi tin nhắn. Cảm ơn bạn!", 200);
}

export default {
  fetch(request, env, ctx) {
    if (request.method === "POST" && new URL(request.url).pathname === "/api/lien-he")
      return contact(request, env);
    return app.fetch(request, env, ctx);
  },

  // Dọn bộ đếm liên hệ, và giữ việc dọn tài khoản đã xóa hằng ngày
  scheduled(event, env, ctx) {
    ctx.waitUntil(cleanLog(env));
    return app.scheduled(event, env, ctx);
  }
};