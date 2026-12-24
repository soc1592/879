// Thêm nút con mắt vào mọi ô mật khẩu trên trang
const MAT = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">'
    + '<path d="M2 12Q12 1 22 12Q12 23 2 12Z"/><circle cx="12" cy="12" r="3"/>';

document.querySelectorAll('input[type="password"]').forEach((o) => {
    const khung = document.createElement("span");
    khung.style.cssText = "display: block; position: relative;";
    o.replaceWith(khung);
    o.style.paddingRight = "48px";   // chừa chỗ cho nút

    const nut = document.createElement("button");
    nut.type = "button";             // bấm vào không gửi form
    nut.style.cssText = "position: absolute; right: 6px; top: 50%; transform: translateY(-50%); width: auto; padding: 4px; line-height: 0; border: 0; background: none; color: var(--vang-nau); cursor: pointer;";

    function dat(hien) {
        o.type = hien ? "text" : "password";
        // Đang hiện mật khẩu thì vẽ thêm gạch chéo qua mắt
        nut.innerHTML = MAT + (hien ? '<path d="M4 4L20 20"/>' : "") + "</svg>";
        nut.setAttribute("aria-label", hien ? "Ẩn mật khẩu" : "Hiện mật khẩu");
    }
    dat(false);

    nut.addEventListener("click", () => dat(o.type === "password"));
    o.form?.addEventListener("reset", () => dat(false));   // xóa form thì ẩn lại
    khung.append(o, nut);
});