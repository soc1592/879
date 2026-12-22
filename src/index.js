export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === "/api/xin-chao") {
      return Response.json({ loiChao: "Xin chào từ Sóc Bay!" });
    }

    return new Response("Không tìm thấy", { status: 404 });
  }
};
