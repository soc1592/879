// Nhật ký học tập. Mọi yêu cầu khác vẫn do lien-he.js và index.js xử lý như cũ.
import app from "./lien-he.js";

const MAX_TITLE = 100;
const MAX_CONTENT = 5000;
const MAX_COMMENT = 1000;
const KEEP_DELETED_SECONDS = 30 * 24 * 60 * 60;   // giống index.js

const json = (message, status, extra = {}) =>
  Response.json({ message, ...extra }, { status, headers: { "Cache-Control": "no-store" } });

// Tài khoản đang đăng nhập, không có thì null
async function currentUser(request, env) {
  const token = (request.headers.get("Cookie") ?? "")
    .match(/(?:^|;\s*)__Host-session=([a-f0-9]{64})/)?.[1];
  if (!token) return null;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const tokenHash = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return env.DB.prepare(
    "SELECT u.id, u.username, u.is_admin FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.verified = 1 AND u.banned = 0 AND u.deleted_at = 0"
  ).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
}

// Ai cũng đọc được bài và thấy số lượt. Nội dung bình luận chỉ gửi cho người đã đăng nhập.
// Lượt thích, bình luận của tài khoản đã khóa hoặc đã xóa thì không tính, không hiện.
async function listPosts(request, env) {
  const user = await currentUser(request, env);
  const active = "JOIN users u ON u.id = x.user_id AND u.banned = 0 AND u.deleted_at = 0";

  const { results: posts } = await env.DB.prepare(
    `SELECT p.id, p.title, p.content, p.created_at,
       (SELECT COUNT(*) FROM likes x ${active} WHERE x.post_id = p.id) AS likes,
       (SELECT COUNT(*) FROM comments x ${active} WHERE x.post_id = p.id
         AND (x.parent_id = 0 OR x.parent_id IN (SELECT x.id FROM comments x ${active}))) AS comment_count,
       EXISTS (SELECT 1 FROM likes WHERE post_id = p.id AND user_id = ?) AS liked
     FROM posts p ORDER BY p.id DESC LIMIT 100`
  ).bind(user?.id ?? 0).all();

  if (user) {
    const { results: comments } = await env.DB.prepare(
      `SELECT x.id, x.post_id, x.parent_id, x.user_id, x.content, x.created_at, u.username,
         (SELECT COUNT(*) FROM comment_likes l JOIN users lu ON lu.id = l.user_id
           AND lu.banned = 0 AND lu.deleted_at = 0 WHERE l.comment_id = x.id) AS likes,
         EXISTS (SELECT 1 FROM comment_likes WHERE comment_id = x.id AND user_id = ?) AS liked
       FROM comments x ${active}
       WHERE x.post_id IN (SELECT id FROM posts ORDER BY id DESC LIMIT 100)
       ORDER BY x.id`
    ).bind(user.id).all();

    const view = ({ post_id, parent_id, user_id, ...c }) =>
      ({ ...c, can_delete: user_id === user.id || user.is_admin === 1 });
    // Bình luận gốc, mỗi bình luận kèm các câu trả lời của nó
    for (const post of posts)
      post.comments = comments
        .filter((c) => c.post_id === post.id && c.parent_id === 0)
        .map((c) => ({ ...view(c), replies: comments.filter((r) => r.parent_id === c.id).map(view) }));
  }

  return json("OK", 200, { posts, admin: user?.is_admin === 1, loggedIn: Boolean(user) });
}

// Kiểm tra trước khi cho sửa dữ liệu. Trả về { body } hoặc { error }
async function adminBody(request, env) {
  if (request.headers.get("Origin") !== new URL(request.url).origin)
    return { error: json("Yêu cầu không hợp lệ", 403) };
  const user = await currentUser(request, env);
  if (user?.is_admin !== 1)
    return { error: json("Bạn không có quyền làm việc này", 403) };
  try {
    return { body: (await request.json()) ?? {} };
  } catch {
    return { error: json("Dữ liệu không hợp lệ", 400) };
  }
}

// Kiểm tra cho việc của thành viên. Trả về { user, body } hoặc { error }
async function memberBody(request, env) {
  if (request.headers.get("Origin") !== new URL(request.url).origin)
    return { error: json("Yêu cầu không hợp lệ", 403) };
  const user = await currentUser(request, env);
  if (!user) return { error: json("Bạn cần đăng nhập để thích hoặc bình luận", 401) };
  try {
    return { user, body: (await request.json()) ?? {} };
  } catch {
    return { error: json("Dữ liệu không hợp lệ", 400) };
  }
}

const findPost = (env, id) =>
  env.DB.prepare("SELECT id FROM posts WHERE id = ?").bind(Number(id)).first();

async function likePost(request, env) {
  const { user, body, error } = await memberBody(request, env);
  if (error) return error;
  const post = await findPost(env, body.id);
  if (!post) return json("Không tìm thấy bài này", 404);

  // Mỗi tài khoản chỉ thích được một lần cho mỗi bài
  await env.DB.prepare(body.liked === true
    ? "INSERT OR IGNORE INTO likes (post_id, user_id) VALUES (?, ?)"
    : "DELETE FROM likes WHERE post_id = ? AND user_id = ?"
  ).bind(post.id, user.id).run();
  return json("OK", 200);
}

async function addComment(request, env) {
  const { user, body, error } = await memberBody(request, env);
  if (error) return error;

  const content = String(body.content ?? "").replace(/\r\n/g, "\n").trim();
  if (content.length < 1 || content.length > MAX_COMMENT)
    return json(`Bình luận gồm 1-${MAX_COMMENT} ký tự`, 400);

  // Mỗi tài khoản tối đa 5 bình luận một phút
  const { success } = await env.REGISTER_LIMITER.limit({ key: `binh-luan:${user.id}` });
  if (!success) return json("Bạn bình luận quá nhanh, hãy đợi 1 phút", 429);

  const post = await findPost(env, body.id);
  if (!post) return json("Không tìm thấy bài này", 404);

  // Có parent là trả lời một bình luận. Trả lời của trả lời vẫn gom về bình luận gốc
  let parentId = 0;
  if (body.parent) {
    const parent = await env.DB.prepare("SELECT id, parent_id FROM comments WHERE id = ? AND post_id = ?")
      .bind(Number(body.parent), post.id).first();
    if (!parent) return json("Bình luận này không còn nữa", 404);
    parentId = parent.parent_id || parent.id;
  }

  await env.DB.prepare("INSERT INTO comments (post_id, parent_id, user_id, content, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(post.id, parentId, user.id, content, Math.floor(Date.now() / 1000)).run();
  return json("Đã gửi bình luận", 201);
}

// Xóa bình luận của chính mình; quản trị viên xóa được mọi bình luận
async function deleteComment(request, env) {
  const { user, body, error } = await memberBody(request, env);
  if (error) return error;

  const row = await env.DB.prepare(
    "SELECT id FROM comments WHERE id = ? AND (user_id = ? OR ? = 1)"
  ).bind(Number(body.id), user.id, user.is_admin).first();
  if (!row) return json("Không xóa được bình luận này", 404);

  // Xóa bình luận thì xóa luôn các trả lời và lượt thích của chúng
  await env.DB.batch([
    env.DB.prepare("DELETE FROM comment_likes WHERE comment_id IN (SELECT id FROM comments WHERE id = ? OR parent_id = ?)")
      .bind(row.id, row.id),
    env.DB.prepare("DELETE FROM comments WHERE id = ? OR parent_id = ?").bind(row.id, row.id)
  ]);
  return json("Đã xóa bình luận", 200);
}

async function likeComment(request, env) {
  const { user, body, error } = await memberBody(request, env);
  if (error) return error;
  const comment = await env.DB.prepare("SELECT id FROM comments WHERE id = ?")
    .bind(Number(body.id)).first();
  if (!comment) return json("Bình luận này không còn nữa", 404);

  await env.DB.prepare(body.liked === true
    ? "INSERT OR IGNORE INTO comment_likes (comment_id, user_id) VALUES (?, ?)"
    : "DELETE FROM comment_likes WHERE comment_id = ? AND user_id = ?"
  ).bind(comment.id, user.id).run();
  return json("OK", 200);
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
  // Xóa luôn lượt thích và bình luận của bài
  if (row)
    await env.DB.batch([
      env.DB.prepare("DELETE FROM likes WHERE post_id = ?").bind(row.id),
      env.DB.prepare("DELETE FROM comment_likes WHERE comment_id IN (SELECT id FROM comments WHERE post_id = ?)").bind(row.id),
      env.DB.prepare("DELETE FROM comments WHERE post_id = ?").bind(row.id)
    ]);
  return row ? json("Đã xóa bài", 200) : json("Không tìm thấy bài này", 404);
}

const routes = {
  "GET /api/nhat-ky": listPosts,
  "POST /api/nhat-ky": savePost,
  "POST /api/nhat-ky/xoa": deletePost,
  "POST /api/nhat-ky/thich": likePost,
  "POST /api/nhat-ky/binh-luan": addComment,
  "POST /api/nhat-ky/binh-luan/xoa": deleteComment,
  "POST /api/nhat-ky/binh-luan/thich": likeComment
};

// Xóa vĩnh viễn lượt thích, bình luận của tài khoản đã bị xóa quá 30 ngày
function cleanOrphans(env) {
  const gone = "user_id NOT IN (SELECT id FROM users WHERE deleted_at = 0 OR deleted_at > ?)";
  const limit = Math.floor(Date.now() / 1000) - KEEP_DELETED_SECONDS;
  return env.DB.batch([
    env.DB.prepare(`DELETE FROM likes WHERE ${gone}`).bind(limit),
    env.DB.prepare(`DELETE FROM comments WHERE ${gone}`).bind(limit),
    // Trả lời mất bình luận gốc, lượt thích mất bình luận
    env.DB.prepare("DELETE FROM comments WHERE parent_id > 0 AND parent_id NOT IN (SELECT id FROM comments)"),
    env.DB.prepare(`DELETE FROM comment_likes WHERE ${gone}`).bind(limit),
    env.DB.prepare("DELETE FROM comment_likes WHERE comment_id NOT IN (SELECT id FROM comments)")
  ]);
}

export default {
  fetch(request, env, ctx) {
    const handler = routes[`${request.method} ${new URL(request.url).pathname}`];
    return handler ? handler(request, env) : app.fetch(request, env, ctx);
  },

  // Dọn dẹp hằng ngày, giữ cả việc dọn cũ
  scheduled(event, env, ctx) {
    ctx.waitUntil(cleanOrphans(env));
    return app.scheduled(event, env, ctx);
  }
};