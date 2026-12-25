// Nhật ký học tập. Mọi yêu cầu khác vẫn do lien-he.js và index.js xử lý như cũ.
import app from "./lien-he.js";

const MAX_TITLE = 100;
const MAX_CONTENT = 5000;

const json = (message, status, extra = {}) =>
  Response.json({ message, ...extra }, { status, headers: { "Cache-Control": "no-store" } });

// Người đang đăng nhập có phải quản trị viên không
async function isAdmin(request, env) {
  const token = (request.headers.get("Cookie") ?? "")
    .match(/(?:^|;\s*)__Host-session=([a-f0-9]{64})/)?.[1];
  if (!token) return false;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const tokenHash = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  const row = await env.DB.prepare(
    "SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.is_admin = 1 AND u.banned = 0 AND u.deleted_at = 0"
  ).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  return Boolean(row);
}

// Ai cũng đọc được; kèm cho biết người xem có phải quản trị viên không
async function listPosts(request, env) {
  const { results } = await env.DB.prepare(
    "SELECT id, title, content, created_at FROM posts ORDER BY id DESC LIMIT 100"
  ).all();
  return json("OK", 200, { posts: results, admin: await isAdmin(request, env) });
}

// Kiểm tra trước khi cho sửa dữ liệu. Trả về { body } hoặc { error }
async function adminBody(request, env) {
  if (request.headers.get("Origin") !== new URL(request.url).origin)
    return { error: json("Yêu cầu không hợp lệ", 403) };
  if (!(await isAdmin(request, env)))
    return { error: json("Bạn không có quyền làm việc này", 403) };
  try {
    return { body: (await request.json()) ?? {} };
  } catch {
    return { error: json("Dữ liệu không hợp lệ", 400) };
  }
}

// Không có id thì đăng bài mới, có id thì sửa bài đó
async function savePost(request, env) {
  const { body, error } = await adminBody(request, env);
  if (error) return error;

  const title = String(body.title ?? "").trim();
  const content = String(body.content ?? "").replace(/\r\n/g, "\n").trim();
  if (title.length < 1 || title.length > MAX_TITLE)
    return json(`Tiêu đề gồm 1-${MAX_TITLE} ký tự`, 400);
  if (content.length < 1 || content.length > MAX_CONTENT)
    return json(`Nội dung gồm 1-${MAX_CONTENT} ký tự`, 400);

  if (!body.id) {
    await env.DB.prepare("INSERT INTO posts (title, content, created_at) VALUES (?, ?, ?)")
      .bind(title, content, Math.floor(Date.now() / 1000)).run();
    return json("Đã đăng bài", 201);
  }

  const row = await env.DB.prepare(
    "UPDATE posts SET title = ?, content = ? WHERE id = ? RETURNING id"
  ).bind(title, content, Number(body.id)).first();
  return row ? json("Đã lưu thay đổi", 200) : json("Không tìm thấy bài này", 404);
}

async function deletePost(request, env) {
  const { body, error } = await adminBody(request, env);
  if (error) return error;

  const row = await env.DB.prepare("DELETE FROM posts WHERE id = ? RETURNING id")
    .bind(Number(body.id)).first();
  return row ? json("Đã xóa bài", 200) : json("Không tìm thấy bài này", 404);
}

const routes = {
  "GET /api/nhat-ky": listPosts,
  "POST /api/nhat-ky": savePost,
  "POST /api/nhat-ky/xoa": deletePost
};

export default {
  fetch(request, env, ctx) {
    const handler = routes[`${request.method} ${new URL(request.url).pathname}`];
    return handler ? handler(request, env) : app.fetch(request, env, ctx);
  },

  // Giữ nguyên việc dọn dẹp hằng ngày
  scheduled(event, env, ctx) {
    return app.scheduled(event, env, ctx);
  }
};