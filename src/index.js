const ITERATIONS = 100000;
const SESSION_SECONDS = 7 * 24 * 60 * 60;
const VERIFY_SECONDS = 24 * 60 * 60;
const RESET_SECONDS = 30 * 60;
const MAX_ATTEMPTS = 5;               // sai bao nhiêu lần thì khóa tài khoản
const LOCK_SECONDS = 15 * 60;
const MAX_IP_FAILS = 20;              // sai bao nhiêu lần thì chặn IP
const IP_WINDOW_SECONDS = 24 * 60 * 60;
const IP_BLOCK_SECONDS = 24 * 60 * 60;
const COOKIE = "__Host-session";

const json = (message, status, extra = {}) =>
  Response.json({ message, ...extra }, { status, headers: { "Cache-Control": "no-store" } });
const toBase64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const toHex = (bytes) =>
  [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
const newToken = () => toHex(crypto.getRandomValues(new Uint8Array(32)));
const sha256 = async (text) =>
  toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
const now = () => Math.floor(Date.now() / 1000);
const cookie = (value, maxAge) =>
  `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
const getToken = (request) =>
  (request.headers.get("Cookie") ?? "").match(/(?:^|;\s*)__Host-session=([a-f0-9]{64})/)?.[1];
const clientIp = (request) => request.headers.get("CF-Connecting-IP") ?? "unknown";
const sameOrigin = (request) =>
  request.headers.get("Origin") === new URL(request.url).origin;

async function readBody(request) {
  try {
    return (await request.json()) ?? {};
  } catch {
    return null;
  }
}

async function hashPassword(password, salt, iterations) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256
  ));
}

async function checkPassword(password, user) {
  const hash = await hashPassword(password, fromBase64(user.salt), user.iterations);
  return crypto.subtle.timingSafeEqual(hash, fromBase64(user.password_hash));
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

// Trả về phản hồi báo chặn nếu IP đang bị chặn, ngược lại trả về null
async function blockedResponse(env, ip) {
  const row = await env.DB.prepare(
    "SELECT blocked_until FROM ip_fails WHERE ip = ? AND blocked_until > ?"
  ).bind(ip, now()).first();
  if (!row) return null;
  const hours = Math.max(1, Math.ceil((row.blocked_until - now()) / 3600));
  return json(`Mạng của bạn bị tạm chặn do nhập sai quá nhiều. Thử lại sau khoảng ${hours} giờ.`, 403);
}

async function recordIpFail(env, ip) {
  const time = now();
  const windowStart = time - IP_WINDOW_SECONDS;

  // Dọn dữ liệu cũ
  await env.DB.prepare("DELETE FROM ip_fails WHERE window_start <= ? AND blocked_until <= ?")
    .bind(windowStart, time).run();

  const row = await env.DB.prepare(
    `INSERT INTO ip_fails (ip, fails, window_start) VALUES (?, 1, ?)
     ON CONFLICT(ip) DO UPDATE SET fails = fails + 1
     RETURNING fails`
  ).bind(ip, time).first();

  if (row.fails >= MAX_IP_FAILS) {
    await env.DB.prepare(
      "UPDATE ip_fails SET fails = 0, window_start = ?, blocked_until = ? WHERE ip = ?"
    ).bind(time, time + IP_BLOCK_SECONDS, ip).run();
  }
}

async function guard(request, env, limiter) {
  const ip = clientIp(request);
  const { success } = await limiter.limit({ key: ip });
  if (!success) return { error: json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429) };

  const blocked = await blockedResponse(env, ip);
  if (blocked) return { error: blocked };

  const body = await readBody(request);
  if (!body) return { error: json("Dữ liệu không hợp lệ", 400) };

  if (!(await isHuman(String(body["cf-turnstile-response"] ?? ""), ip, env)))
    return { error: json("Xác minh không thành công, vui lòng thử lại", 403) };

  return { body };
}

async function currentUser(request, env) {
  const token = getToken(request);
  if (!token) return null;
  return env.DB.prepare(
    "SELECT u.id, u.username, u.password_hash, u.salt, u.iterations FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha256(token), now()).first();
}

async function sendMail(env, to, subject, html) {
  try {
    const res = await fetch(env.MAIL_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ secret: env.MAIL_SECRET, to, subject, html })
    });
    return (await res.json()).ok === true;
  } catch (error) {
    console.log("Gửi mail lỗi:", String(error));
    return false;
  }
}

// table chỉ nhận "verifications" hoặc "resets" (do code truyền vào)
async function sendLink(request, env, { table, userId, username, email, ttl, path, subject, text }) {
  const token = newToken();
  const tokenHash = await sha256(token);
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM ${table} WHERE user_id = ? OR expires_at < ?`)
      .bind(userId, now()),
    env.DB.prepare(`INSERT INTO ${table} (token_hash, user_id, expires_at) VALUES (?, ?, ?)`)
      .bind(tokenHash, userId, now() + ttl)
  ]);

  // username chỉ gồm a-z, 0-9, _ (đã kiểm tra lúc đăng ký) nên chèn vào HTML được
  const link = `${new URL(request.url).origin}/${path}#${token}`;
  const sent = await sendMail(env, email, `${subject} - ${username}`,
    `<p>Chào <strong>${username}</strong>,</p>
     <p>Tài khoản: <strong>${username}</strong></p>
     <p><a href="${link}">${text}</a></p>
     <p>Nếu bạn không yêu cầu, hãy bỏ qua thư này.</p>`);

  if (!sent)
    await env.DB.prepare(`DELETE FROM ${table} WHERE token_hash = ?`).bind(tokenHash).run();
  return sent;
}

const sendVerification = (request, env, userId, username, email) =>
  sendLink(request, env, {
    table: "verifications", userId, username, email, ttl: VERIFY_SECONDS, path: "xac-minh",
    subject: "Xác minh tài khoản Sóc Bay",
    text: "Bấm vào đây để xác minh tài khoản (hết hạn sau 24 giờ)"
  });

const sendLockNotice = (request, env, user) =>
  sendMail(env, user.email, `Tài khoản bị tạm khóa - ${user.username}`,
    `<p>Chào <strong>${user.username}</strong>,</p>
     <p>Tài khoản của bạn bị tạm khóa 15 phút do nhập sai mật khẩu ${MAX_ATTEMPTS} lần.</p>
     <p>Nếu không phải bạn, hoặc bạn quên mật khẩu, hãy
     <a href="${new URL(request.url).origin}/quen-mat-khau">đặt lại mật khẩu</a>.</p>`);

// Đã có liên kết được gửi trong 5 phút gần đây chưa
const sentRecently = (env, table, userId, ttl) =>
  env.DB.prepare(`SELECT 1 FROM ${table} WHERE user_id = ? AND expires_at > ?`)
    .bind(userId, now() + ttl - 300).first();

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

  // Dọn tài khoản quá 24 giờ chưa xác minh
  await env.DB.prepare(
    "DELETE FROM users WHERE verified = 0 AND created_at < datetime('now', '-1 day')"
  ).run();

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt, ITERATIONS);

  let userId;
  try {
    const result = await env.DB.prepare(
      "INSERT INTO users (username, email, password_hash, salt, iterations) VALUES (?, ?, ?, ?, ?)"
    ).bind(username, email, toBase64(hash), toBase64(salt), ITERATIONS).run();
    userId = result.meta.last_row_id;
  } catch (e) {
    if (String(e).includes("UNIQUE"))
      return json("Tên đăng nhập hoặc email đã được dùng", 409);
    console.error(e);
    return json("Lỗi máy chủ, vui lòng thử lại", 500);
  }

  const sent = await sendVerification(request, env, userId, username, email);
  return json(sent
    ? "Đăng ký thành công! Hãy mở email để xác minh (xem cả mục Spam)."
    : "Đã tạo tài khoản nhưng chưa gửi được email. Hãy đăng nhập để gửi lại.", 201);
}

async function verifyEmail(request, env) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const { success } = await env.LOGIN_LIMITER.limit({ key: clientIp(request) });
  if (!success) return json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429);

  const body = await readBody(request);
  const row = await env.DB.prepare(
    "SELECT user_id FROM verifications WHERE token_hash = ? AND expires_at > ?"
  ).bind(await sha256(String(body?.token ?? "")), now()).first();
  if (!row) return json("Liên kết không hợp lệ hoặc đã hết hạn", 400);

  await env.DB.batch([
    env.DB.prepare("UPDATE users SET verified = 1 WHERE id = ?").bind(row.user_id),
    env.DB.prepare("DELETE FROM verifications WHERE user_id = ?").bind(row.user_id)
  ]);
  return json("Xác minh thành công! Bạn có thể đăng nhập.", 200);
}

async function forgotPassword(request, env, ctx) {
  const { body, error } = await guard(request, env, env.LOGIN_LIMITER);
  if (error) return error;

  const email = String(body.email ?? "").trim().toLowerCase();
  const user = await env.DB.prepare("SELECT id, username, email FROM users WHERE email = ?")
    .bind(email).first();

  if (user && !(await sentRecently(env, "resets", user.id, RESET_SECONDS))) {
    // Gửi nền để thời gian phản hồi không tiết lộ email có tồn tại hay không
    ctx.waitUntil(sendLink(request, env, {
      table: "resets", userId: user.id, username: user.username, email: user.email,
      ttl: RESET_SECONDS, path: "dat-lai-mat-khau",
      subject: "Đặt lại mật khẩu Sóc Bay",
      text: "Bấm vào đây để đặt lại mật khẩu (hết hạn sau 30 phút)"
    }));
  }

  return json("Nếu email này đã đăng ký, bạn sẽ nhận được thư (xem cả mục Spam).", 200);
}

async function resetPassword(request, env) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const ip = clientIp(request);
  const { success } = await env.LOGIN_LIMITER.limit({ key: ip });
  if (!success) return json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429);

  const blocked = await blockedResponse(env, ip);
  if (blocked) return blocked;

  const body = await readBody(request);
  const newPassword = String(body?.newPassword ?? "");
  if (newPassword.length < 8 || newPassword.length > 128)
    return json("Mật khẩu phải từ 8 đến 128 ký tự", 400);

  // Xóa và lấy token trong một lệnh, nên mỗi liên kết chỉ dùng được một lần
  const row = await env.DB.prepare(
    "DELETE FROM resets WHERE token_hash = ? AND expires_at > ? RETURNING user_id"
  ).bind(await sha256(String(body?.token ?? "")), now()).first();
  if (!row) return json("Liên kết không hợp lệ hoặc đã hết hạn", 400);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(newPassword, salt, ITERATIONS);

  await env.DB.batch([
    env.DB.prepare("UPDATE users SET password_hash = ?, salt = ?, iterations = ?, verified = 1, failed_attempts = 0, locked_until = 0 WHERE id = ?")
      .bind(toBase64(hash), toBase64(salt), ITERATIONS, row.user_id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(row.user_id),
    env.DB.prepare("DELETE FROM verifications WHERE user_id = ?").bind(row.user_id)
  ]);
  return json("Đặt lại mật khẩu thành công!", 200);
}

async function attemptLogin(request, env, ctx, body) {
  const account = String(body.account ?? "").trim().toLowerCase();
  const password = String(body.password ?? "");
  const wrong = () => json("Sai tài khoản hoặc mật khẩu", 401);
  if (!account || !password || password.length > 128) return wrong();

  const user = await env.DB.prepare(
    "SELECT id, username, email, verified, password_hash, salt, iterations, locked_until FROM users WHERE username = ? OR email = ?"
  ).bind(account, account).first();

  if (!user) {
    await hashPassword(password, new Uint8Array(16), ITERATIONS);
    return wrong();
  }

  const locked = (seconds) => json(
    `Tài khoản đang tạm khóa. Thử lại sau ${Math.max(1, Math.ceil(seconds / 60))} phút hoặc dùng Quên mật khẩu.`, 423);

  // Đếm lượt thử trước khi kiểm tra; không trả về dòng nào nghĩa là đang bị khóa
  const attempt = await env.DB.prepare(
    "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ? AND locked_until <= ? RETURNING failed_attempts"
  ).bind(user.id, now()).first();
  if (!attempt) return locked(user.locked_until - now());

  const lock = () => env.DB.prepare(
    "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?"
  ).bind(now() + LOCK_SECONDS, user.id).run();

  if (attempt.failed_attempts > MAX_ATTEMPTS) {
    await lock();
    return locked(LOCK_SECONDS);
  }

  if (!(await checkPassword(password, user))) {
    const remaining = MAX_ATTEMPTS - attempt.failed_attempts;
    if (remaining > 0)
      return json(`Sai mật khẩu. Bạn còn ${remaining} lần thử.`, 401);

    await lock();
    ctx.waitUntil(sendLockNotice(request, env, user));
    return locked(LOCK_SECONDS);
  }

  // Đúng mật khẩu thì đếm lại từ đầu
  await env.DB.prepare("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?")
    .bind(user.id).run();

  if (!user.verified) {
    const recent = await sentRecently(env, "verifications", user.id, VERIFY_SECONDS);
    if (!recent && !(await sendVerification(request, env, user.id, user.username, user.email)))
      return json("Chưa gửi được email xác minh, vui lòng thử lại sau", 502);
    return json("Email chưa được xác minh. Hãy kiểm tra hộp thư và mục Spam.", 403);
  }

  const token = newToken();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now()),
    env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
      .bind(await sha256(token), user.id, now() + SESSION_SECONDS)
  ]);

  const res = json("Đăng nhập thành công!", 200, { username: user.username });
  res.headers.set("Set-Cookie", cookie(token, SESSION_SECONDS));
  return res;
}

async function login(request, env, ctx) {
  const { body, error } = await guard(request, env, env.LOGIN_LIMITER);
  if (error) return error;

  const res = await attemptLogin(request, env, ctx, body);
  // 401: sai tài khoản/mật khẩu, 423: cố đăng nhập vào tài khoản đang khóa
  if (res.status === 401 || res.status === 423)
    await recordIpFail(env, clientIp(request));
  return res;
}

async function me(request, env) {
  const user = await currentUser(request, env);
  return user
    ? json("OK", 200, { username: user.username })
    : json("Chưa đăng nhập", 401);
}

async function logout(request, env) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const token = getToken(request);
  if (token)
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
      .bind(await sha256(token)).run();

  const res = json("Đã đăng xuất", 200);
  res.headers.set("Set-Cookie", cookie("", 0));
  return res;
}

async function deleteAccount(request, env) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const { success } = await env.LOGIN_LIMITER.limit({ key: clientIp(request) });
  if (!success) return json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429);

  const user = await currentUser(request, env);
  if (!user) return json("Bạn cần đăng nhập trước", 401);

  const body = await readBody(request);
  const password = String(body?.password ?? "");
  if (!password || password.length > 128 || !(await checkPassword(password, user)))
    return json("Mật khẩu không đúng", 403);

  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM verifications WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM resets WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM users WHERE id = ?").bind(user.id)
  ]);

  const res = json("Đã xóa tài khoản", 200);
  res.headers.set("Set-Cookie", cookie("", 0));
  return res;
}

async function changePassword(request, env) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const { success } = await env.LOGIN_LIMITER.limit({ key: clientIp(request) });
  if (!success) return json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429);

  const user = await currentUser(request, env);
  if (!user) return json("Bạn cần đăng nhập trước", 401);

  const body = await readBody(request);
  const oldPassword = String(body?.oldPassword ?? "");
  const newPassword = String(body?.newPassword ?? "");
  if (newPassword.length < 8 || newPassword.length > 128)
    return json("Mật khẩu mới phải từ 8 đến 128 ký tự", 400);
  if (newPassword === oldPassword)
    return json("Mật khẩu mới phải khác mật khẩu cũ", 400);
  if (!oldPassword || oldPassword.length > 128 || !(await checkPassword(oldPassword, user)))
    return json("Mật khẩu cũ không đúng", 403);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(newPassword, salt, ITERATIONS);
  const token = newToken();

  await env.DB.batch([
    env.DB.prepare("UPDATE users SET password_hash = ?, salt = ?, iterations = ? WHERE id = ?")
      .bind(toBase64(hash), toBase64(salt), ITERATIONS, user.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM resets WHERE user_id = ?").bind(user.id),
    env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
      .bind(await sha256(token), user.id, now() + SESSION_SECONDS)
  ]);

  const res = json("Đổi mật khẩu thành công!", 200);
  res.headers.set("Set-Cookie", cookie(token, SESSION_SECONDS));
  return res;
}

const routes = {
  "POST /api/dang-ky": register,
  "POST /api/xac-minh": verifyEmail,
  "POST /api/quen-mat-khau": forgotPassword,
  "POST /api/dat-lai-mat-khau": resetPassword,
  "POST /api/dang-nhap": login,
  "POST /api/dang-xuat": logout,
  "POST /api/xoa-tai-khoan": deleteAccount,
  "POST /api/doi-mat-khau": changePassword,
  "GET /api/toi": me
};

export default {
  async fetch(request, env, ctx) {
    const handler = routes[`${request.method} ${new URL(request.url).pathname}`];
    return handler ? handler(request, env, ctx) : new Response("Không tìm thấy", { status: 404 });
  }
};