const ITERATIONS = 100000;
const SESSION_SECONDS = 7 * 24 * 60 * 60;
const COOKIE = "__Host-session";

const json = (message, status, extra = {}) =>
  Response.json({ message, ...extra }, { status, headers: { "Cache-Control": "no-store" } });

const toBase64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const toHex = (bytes) =>
  [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (text) =>
  toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
const now = () => Math.floor(Date.now() / 1000);
const cookie = (value, maxAge) =>
  `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;

function getToken(request) {
  const header = request.headers.get("Cookie") ?? "";
  return header.match(/(?:^|;\s*)__Host-session=([a-f0-9]{64})/)?.[1];
}

async function hashPassword(password, salt, iterations) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  return crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256
  );
}

async function isHuman(token, ip, env) {
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secret: env.TURNSTILE_SECRET, response: token, remoteip: ip })
  });
  const data = await res.json();
  return data.success === true;
}

// Kiểm tra chung: giới hạn tần suất, đọc dữ liệu, Turnstile
async function guard(request, env, limiter) {
  const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const { success } = await limiter.limit({ key: ip });
  if (!success) return { error: json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429) };

  let body;
  try {
    body = await request.json();
  } catch {
    return { error: json("Dữ liệu không hợp lệ", 400) };
  }

  if (!(await isHuman(String(body?.["cf-turnstile-response"] ?? ""), ip, env)))
    return { error: json("Xác minh không thành công, vui lòng thử lại", 403) };

  return { body };
}

async function register(request, env) {
  const { body, error } = await guard(request, env, env.REGISTER_LIMITER);
  if (error) return error;

  const username = String(body.username ?? "").trim().toLowerCase();
  const email = String(body.email ?? "").trim().toLowerCase();
  const password = String(body.password ?? "");

  if (!/^[a-z0-9_]{3,20}$/.test(username))
    return json("Tên đăng nhập gồm 3-20 ký tự: chữ không dấu, số, _", 400);
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return json("Email không hợp lệ", 400);
  if (password.length < 8 || password.length > 128)
    return json("Mật khẩu phải từ 8 đến 128 ký tự", 400);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt, ITERATIONS);

  try {
    await env.DB.prepare(
      "INSERT INTO users (username, email, password_hash, salt, iterations) VALUES (?, ?, ?, ?, ?)"
    ).bind(username, email, toBase64(hash), toBase64(salt), ITERATIONS).run();
  } catch (e) {
    if (String(e).includes("UNIQUE"))
      return json("Tên đăng nhập hoặc email đã được dùng", 409);
    console.error(e);
    return json("Lỗi máy chủ, vui lòng thử lại", 500);
  }

  return json("Đăng ký thành công!", 201);
}

async function login(request, env) {
  const { body, error } = await guard(request, env, env.LOGIN_LIMITER);
  if (error) return error;

  const account = String(body.account ?? "").trim().toLowerCase();
  const password = String(body.password ?? "");
  if (!account || !password || password.length > 128)
    return json("Sai tài khoản hoặc mật khẩu", 401);

  const user = await env.DB.prepare(
    "SELECT id, username, password_hash, salt, iterations FROM users WHERE username = ? OR email = ?"
  ).bind(account, account).first();

  // Vẫn băm khi không có tài khoản để thời gian phản hồi tương đương
  const hash = new Uint8Array(await hashPassword(
    password,
    user ? fromBase64(user.salt) : new Uint8Array(16),
    user ? user.iterations : ITERATIONS
  ));
  const ok = user && crypto.subtle.timingSafeEqual(hash, fromBase64(user.password_hash));
  if (!ok) return json("Sai tài khoản hoặc mật khẩu", 401);

  const token = toHex(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now()),
    env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
      .bind(await sha256(token), user.id, now() + SESSION_SECONDS)
  ]);

  const res = json("Đăng nhập thành công!", 200, { username: user.username });
  res.headers.set("Set-Cookie", cookie(token, SESSION_SECONDS));
  return res;
}

async function me(request, env) {
  const token = getToken(request);
  if (!token) return json("Chưa đăng nhập", 401);

  const user = await env.DB.prepare(
    "SELECT u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha256(token), now()).first();

  return user
    ? json("OK", 200, { username: user.username })
    : json("Chưa đăng nhập", 401);
}

async function logout(request, env) {
  if (request.headers.get("Origin") !== new URL(request.url).origin)
    return json("Yêu cầu không hợp lệ", 403);

  const token = getToken(request);
  if (token)
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(await sha256(token)).run();

  const res = json("Đã đăng xuất", 200);
  res.headers.set("Set-Cookie", cookie("", 0));
  return res;
}

async function deleteAccount(request, env) {
  if (request.headers.get("Origin") !== new URL(request.url).origin)
    return json("Yêu cầu không hợp lệ", 403);

  const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const { success } = await env.LOGIN_LIMITER.limit({ key: ip });
  if (!success) return json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429);

  const token = getToken(request);
  if (!token) return json("Bạn cần đăng nhập trước", 401);

  const user = await env.DB.prepare(
    "SELECT u.id, u.password_hash, u.salt, u.iterations FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha256(token), now()).first();
  if (!user) return json("Bạn cần đăng nhập trước", 401);

  let body;
  try {
    body = await request.json();
  } catch {
    return json("Dữ liệu không hợp lệ", 400);
  }

  const password = String(body?.password ?? "");
  if (!password || password.length > 128) return json("Mật khẩu không đúng", 403);

  const hash = new Uint8Array(
    await hashPassword(password, fromBase64(user.salt), user.iterations)
  );
  if (!crypto.subtle.timingSafeEqual(hash, fromBase64(user.password_hash)))
    return json("Mật khẩu không đúng", 403);

  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM users WHERE id = ?").bind(user.id)
  ]);

  const res = json("Đã xóa tài khoản", 200);
  res.headers.set("Set-Cookie", cookie("", 0));
  return res;
}
async function changePassword(request, env) {
  if (request.headers.get("Origin") !== new URL(request.url).origin)
    return json("Yêu cầu không hợp lệ", 403);

  const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const { success } = await env.LOGIN_LIMITER.limit({ key: ip });
  if (!success) return json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429);

  const token = getToken(request);
  if (!token) return json("Bạn cần đăng nhập trước", 401);

  const user = await env.DB.prepare(
    "SELECT u.id, u.password_hash, u.salt, u.iterations FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha256(token), now()).first();
  if (!user) return json("Bạn cần đăng nhập trước", 401);

  let body;
  try {
    body = await request.json();
  } catch {
    return json("Dữ liệu không hợp lệ", 400);
  }

  const oldPassword = String(body?.oldPassword ?? "");
  const newPassword = String(body?.newPassword ?? "");
  if (newPassword.length < 8 || newPassword.length > 128)
    return json("Mật khẩu mới phải từ 8 đến 128 ký tự", 400);
  if (newPassword === oldPassword)
    return json("Mật khẩu mới phải khác mật khẩu cũ", 400);
  if (!oldPassword || oldPassword.length > 128)
    return json("Mật khẩu cũ không đúng", 403);

  const oldHash = new Uint8Array(
    await hashPassword(oldPassword, fromBase64(user.salt), user.iterations)
  );
  if (!crypto.subtle.timingSafeEqual(oldHash, fromBase64(user.password_hash)))
    return json("Mật khẩu cũ không đúng", 403);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(newPassword, salt, ITERATIONS);
  const newToken = toHex(crypto.getRandomValues(new Uint8Array(32)));

  await env.DB.batch([
    env.DB.prepare("UPDATE users SET password_hash = ?, salt = ?, iterations = ? WHERE id = ?")
      .bind(toBase64(hash), toBase64(salt), ITERATIONS, user.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
    env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
      .bind(await sha256(newToken), user.id, now() + SESSION_SECONDS)
  ]);

  const res = json("Đổi mật khẩu thành công!", 200);
  res.headers.set("Set-Cookie", cookie(newToken, SESSION_SECONDS));
  return res;
}
export default {
  async fetch(request, env) {
    const route = `${request.method} ${new URL(request.url).pathname}`;
    if (route === "POST /api/dang-ky") return register(request, env);
    if (route === "POST /api/dang-nhap") return login(request, env);
    if (route === "POST /api/dang-xuat") return logout(request, env);
    if (route === "POST /api/xoa-tai-khoan") return deleteAccount(request, env);
    if (route === "GET /api/toi") return me(request, env);
    if (route === "POST /api/doi-mat-khau") return changePassword(request, env);
    return new Response("Không tìm thấy", { status: 404 });
  }
};