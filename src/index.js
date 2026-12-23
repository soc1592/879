const ITERATIONS = 100000;

const json = (message, status) => Response.json({ message }, { status });

const toBase64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  return crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: ITERATIONS }, key, 256
  );
}

async function register(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json("Dữ liệu không hợp lệ", 400);
  }

  const username = String(body?.username ?? "").trim().toLowerCase();
  const email = String(body?.email ?? "").trim().toLowerCase();
  const password = String(body?.password ?? "");

  if (!/^[a-z0-9_]{3,20}$/.test(username))
    return json("Tên đăng nhập gồm 3-20 ký tự: chữ không dấu, số, _", 400);
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return json("Email không hợp lệ", 400);
  if (password.length < 8 || password.length > 128)
    return json("Mật khẩu phải từ 8 đến 128 ký tự", 400);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt);

  try {
    await env.DB.prepare(
      "INSERT INTO users (username, email, password_hash, salt, iterations) VALUES (?, ?, ?, ?, ?)"
    ).bind(username, email, toBase64(hash), toBase64(salt), ITERATIONS).run();
  } catch (error) {
    if (String(error).includes("UNIQUE"))
      return json("Tên đăng nhập hoặc email đã được dùng", 409);
    console.error(error);
    return json("Lỗi máy chủ, vui lòng thử lại", 500);
  }

  return json("Đăng ký thành công!", 201);
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === "/api/dang-ky" && request.method === "POST")
      return register(request, env);
    return new Response("Không tìm thấy", { status: 404 });
  }
};
