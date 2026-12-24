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
const KEEP_DELETED_SECONDS = 30 * 24 * 60 * 60;   // giữ tài khoản đã xóa 30 ngày

// Mật khẩu quá phổ biến, không cho dùng (viết chữ thường)
const COMMON_PASSWORDS = new Set([
  "12345678", "123456789", "1234567890", "123123123", "987654321", "87654321",
  "11223344", "12341234", "123454321", "147258369", "1q2w3e4r", "1q2w3e4r5t",
  "1qaz2wsx", "qwertyui", "qwertyuiop", "qwerty123", "asdfghjkl", "zxcvbnm123",
  "password", "password1", "password123", "passw0rd", "p@ssw0rd", "abc12345",
  "abcd1234", "abc123456", "iloveyou", "sunshine", "princess", "football",
  "baseball", "superman", "trustno1", "welcome1", "admin123", "admin1234",
  "letmein123", "matkhau1", "matkhau123", "anhyeuem", "anhyeuem123",
  "emyeuanh", "khongbiet", "123456789a", "a123456789", "aa123456"
]);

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

// Trả về lý do nếu mật khẩu quá yếu, ngược lại trả về null
function weakPassword(password, username, email) {
  const p = password.toLowerCase();
  if (COMMON_PASSWORDS.has(p) || /^(.)\1*$/.test(p))
    return "Mật khẩu này quá phổ biến, dễ bị đoán. Hãy chọn mật khẩu khác.";
  if (p === username || p === email || p === email.split("@")[0])
    return "Mật khẩu không được trùng tên đăng nhập hoặc email.";
  return null;
}

// Kiểm tra mật khẩu, có đếm số lần sai và khóa tài khoản.
// Đúng thì trả về null, sai hoặc đang khóa thì trả về phản hồi báo lỗi.
async function verifyWithLock(request, env, ctx, user, password) {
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
  return null;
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
    "SELECT u.id, u.username, u.email, u.password_hash, u.salt, u.iterations, u.locked_until, u.is_admin FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ? AND u.banned = 0 AND u.deleted_at = 0"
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

const sendPasswordNotice = (request, env, user) =>
  sendMail(env, user.email, `Mật khẩu đã được thay đổi - ${user.username}`,
    `<p>Chào <strong>${user.username}</strong>,</p>
     <p>Mật khẩu tài khoản của bạn vừa được thay đổi.</p>
     <p>Nếu không phải bạn, hãy
     <a href="${new URL(request.url).origin}/quen-mat-khau">đặt lại mật khẩu ngay</a>.</p>`);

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
  const weak = weakPassword(password, username, email);
  if (weak) return json(weak, 400);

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
  const user = await env.DB.prepare("SELECT id, username, email FROM users WHERE email = ? AND deleted_at = 0")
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

async function resetPassword(request, env, ctx) {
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

  // Tìm chủ liên kết trước, để mật khẩu yếu bị từ chối mà liên kết vẫn dùng lại được
  const tokenHash = await sha256(String(body?.token ?? ""));
  const user = await env.DB.prepare(
    "SELECT u.username, u.email FROM resets r JOIN users u ON u.id = r.user_id WHERE r.token_hash = ? AND r.expires_at > ?"
  ).bind(tokenHash, now()).first();
  if (!user) return json("Liên kết không hợp lệ hoặc đã hết hạn", 400);

  const weak = weakPassword(newPassword, user.username, user.email);
  if (weak) return json(weak, 400);

  // Xóa và lấy token trong một lệnh, nên mỗi liên kết chỉ dùng được một lần
  const row = await env.DB.prepare(
    "DELETE FROM resets WHERE token_hash = ? AND expires_at > ? RETURNING user_id"
  ).bind(tokenHash, now()).first();
  if (!row) return json("Liên kết không hợp lệ hoặc đã hết hạn", 400);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(newPassword, salt, ITERATIONS);

  await env.DB.batch([
    env.DB.prepare("UPDATE users SET password_hash = ?, salt = ?, iterations = ?, verified = 1, failed_attempts = 0, locked_until = 0 WHERE id = ?")
      .bind(toBase64(hash), toBase64(salt), ITERATIONS, row.user_id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(row.user_id),
    env.DB.prepare("DELETE FROM verifications WHERE user_id = ?").bind(row.user_id)
  ]);
  ctx.waitUntil(sendPasswordNotice(request, env, user));
  return json("Đặt lại mật khẩu thành công!", 200);
}

async function attemptLogin(request, env, ctx, body) {
  const account = String(body.account ?? "").trim().toLowerCase();
  const password = String(body.password ?? "");
  const wrong = () => json("Sai tài khoản hoặc mật khẩu", 401);
  if (!account || !password || password.length > 128) return wrong();

  const user = await env.DB.prepare(
    "SELECT id, username, email, verified, password_hash, salt, iterations, locked_until, banned FROM users WHERE (username = ? OR email = ?) AND deleted_at = 0"
  ).bind(account, account).first();

  if (!user) {
    await hashPassword(password, new Uint8Array(16), ITERATIONS);
    return wrong();
  }

  const failed = await verifyWithLock(request, env, ctx, user, password);
  if (failed) return failed;

  // Chỉ báo bị khóa sau khi đã nhập đúng mật khẩu
  if (user.banned) return json("Tài khoản đã bị quản trị viên khóa", 403);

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
    ? json("OK", 200, { username: user.username, admin: user.is_admin === 1 })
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

async function deleteAccount(request, env, ctx) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const { success } = await env.LOGIN_LIMITER.limit({ key: clientIp(request) });
  if (!success) return json("Bạn thử quá nhiều lần, hãy đợi 1 phút", 429);

  const user = await currentUser(request, env);
  if (!user) return json("Bạn cần đăng nhập trước", 401);

  const body = await readBody(request);
  const password = String(body?.password ?? "");
  if (!password || password.length > 128)
    return json("Mật khẩu không đúng", 403);
  const failed = await verifyWithLock(request, env, ctx, user, password);
  if (failed) return failed;

  await env.DB.batch([
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM verifications WHERE user_id = ?").bind(user.id),
    env.DB.prepare("DELETE FROM resets WHERE user_id = ?").bind(user.id),
    // Chỉ đánh dấu đã xóa; sau 30 ngày mới xóa vĩnh viễn
    env.DB.prepare("UPDATE users SET deleted_at = ? WHERE id = ?").bind(now(), user.id)
  ]);

  const res = json("Đã xóa tài khoản", 200);
  res.headers.set("Set-Cookie", cookie("", 0));
  return res;
}

async function changePassword(request, env, ctx) {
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
  const weak = weakPassword(newPassword, user.username, user.email);
  if (weak) return json(weak, 400);
  if (!oldPassword || oldPassword.length > 128)
    return json("Mật khẩu cũ không đúng", 403);
  const failed = await verifyWithLock(request, env, ctx, user, oldPassword);
  if (failed) return failed;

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

  ctx.waitUntil(sendPasswordNotice(request, env, user));
  const res = json("Đổi mật khẩu thành công!", 200);
  res.headers.set("Set-Cookie", cookie(token, SESSION_SECONDS));
  return res;
}

// Trả về { user } nếu là quản trị viên, ngược lại trả về { error }
async function requireAdmin(request, env) {
  const user = await currentUser(request, env);
  if (!user) return { error: json("Bạn cần đăng nhập trước", 401) };
  if (user.is_admin !== 1) return { error: json("Bạn không có quyền vào trang này", 403) };
  return { user };
}

// Xóa vĩnh viễn những tài khoản đã xóa quá 30 ngày
const purgeDeleted = (env) =>
  env.DB.prepare("DELETE FROM users WHERE deleted_at > 0 AND deleted_at <= ?")
    .bind(now() - KEEP_DELETED_SECONDS).run();

async function adminListUsers(request, env) {
  const { error } = await requireAdmin(request, env);
  if (error) return error;

  await purgeDeleted(env);
  const { results } = await env.DB.prepare(
    "SELECT id, username, email, verified, banned, is_admin, created_at, deleted_at FROM users ORDER BY id DESC LIMIT 200"
  ).all();
  const users = results.map(({ deleted_at, ...u }) => ({
    ...u,
    deleted: deleted_at > 0,
    days_left: deleted_at > 0
      ? Math.max(1, Math.ceil((deleted_at + KEEP_DELETED_SECONDS - now()) / 86400))
      : null
  }));
  return json("OK", 200, { users });
}

async function adminSetBanned(request, env) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const { error } = await requireAdmin(request, env);
  if (error) return error;

  const body = await readBody(request);
  const id = Number(body?.id);
  const banned = body?.banned === true ? 1 : 0;
  if (!Number.isInteger(id)) return json("Dữ liệu không hợp lệ", 400);

  // Không cho khóa tài khoản quản trị
  const row = await env.DB.prepare(
    "UPDATE users SET banned = ? WHERE id = ? AND is_admin = 0 AND deleted_at = 0 RETURNING username"
  ).bind(banned, id).first();
  if (!row) return json("Không khóa được tài khoản này", 400);

  // Khóa thì đăng xuất người đó ngay
  if (banned)
    await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id).run();

  return json(`${banned ? "Đã khóa" : "Đã mở khóa"} ${row.username}`, 200);
}

// Gửi liên kết đặt lại mật khẩu về email của người dùng; quản trị viên không biết mật khẩu
async function adminSendReset(request, env) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const { error } = await requireAdmin(request, env);
  if (error) return error;

  const body = await readBody(request);
  const id = Number(body?.id);
  if (!Number.isInteger(id)) return json("Dữ liệu không hợp lệ", 400);

  const user = await env.DB.prepare(
    "SELECT id, username, email FROM users WHERE id = ? AND is_admin = 0 AND banned = 0 AND deleted_at = 0"
  ).bind(id).first();
  if (!user) return json("Không gửi được cho tài khoản này (đang bị khóa hoặc không tồn tại)", 400);

  if (await sentRecently(env, "resets", user.id, RESET_SECONDS))
    return json("Vừa gửi liên kết cho tài khoản này, hãy đợi 5 phút", 429);

  const sent = await sendLink(request, env, {
    table: "resets", userId: user.id, username: user.username, email: user.email,
    ttl: RESET_SECONDS, path: "dat-lai-mat-khau",
    subject: "Đặt lại mật khẩu Sóc Bay",
    text: "Quản trị viên đã gửi liên kết này. Bấm vào đây để đặt mật khẩu mới (hết hạn sau 30 phút)"
  });
  return sent
    ? json(`Đã gửi liên kết đặt lại đến ${user.email}`, 200)
    : json("Chưa gửi được email, vui lòng thử lại sau", 502);
}

// Khôi phục tài khoản đã xóa còn trong thời hạn giữ
async function adminRestore(request, env) {
  if (!sameOrigin(request)) return json("Yêu cầu không hợp lệ", 403);
  const { error } = await requireAdmin(request, env);
  if (error) return error;

  const body = await readBody(request);
  const id = Number(body?.id);
  if (!Number.isInteger(id)) return json("Dữ liệu không hợp lệ", 400);

  const row = await env.DB.prepare(
    "UPDATE users SET deleted_at = 0, failed_attempts = 0, locked_until = 0 WHERE id = ? AND deleted_at > ? RETURNING username"
  ).bind(id, now() - KEEP_DELETED_SECONDS).first();
  if (!row) return json("Không khôi phục được (đã quá hạn hoặc chưa bị xóa)", 400);

  return json(`Đã khôi phục ${row.username}`, 200);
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
  "GET /api/toi": me,
  "GET /api/quan-tri/tai-khoan": adminListUsers,
  "POST /api/quan-tri/khoa": adminSetBanned,
  "POST /api/quan-tri/dat-lai": adminSendReset,
  "POST /api/quan-tri/khoi-phuc": adminRestore
};

export default {
  async fetch(request, env, ctx) {
    const handler = routes[`${request.method} ${new URL(request.url).pathname}`];
    return handler ? handler(request, env, ctx) : new Response("Không tìm thấy", { status: 404 });
  },

  // Cloudflare tự gọi mỗi ngày (cấu hình trong wrangler.jsonc)
  async scheduled(event, env, ctx) {
    ctx.waitUntil(purgeDeleted(env));
  }
};