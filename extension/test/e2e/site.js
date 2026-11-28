const http = require("http");
const pages = {
  "/signup": `<title>Create account</title><h1>Sign up</h1><form action="/welcome" method="post">
    <input type="email" name="email" autocomplete="email"><input type="password" name="pw" autocomplete="new-password">
    <input type="password" name="pw2" autocomplete="new-password"><button type="submit">Create account</button></form>`,
  "/welcome": `<title>Welcome</title><h1>Welcome!</h1>`,
  "/login": `<title>Sign in</title><h1>Sign in</h1><form action="/welcome" method="post"><input type="email" name="email" autocomplete="username">
    <input type="password" name="pw" autocomplete="current-password"><button type="submit">Sign in</button></form>`,
  "/change": `<title>Change password</title><h1>Change password</h1><form action="/welcome" method="post">
    <input type="password" name="old" autocomplete="current-password"><input type="password" name="new" autocomplete="new-password">
    <input type="password" name="new2" autocomplete="new-password"><button type="submit">Change password</button></form>`,
  "/fake": `<title>Sign up</title><h1>Sign up</h1><form id=f action="/welcome" method="post"><input type="email" name="email" value="victim@example.com">
    <input type="password" name="pw" autocomplete="new-password" value="planted-1234"><button type="submit">Create account</button></form>
    <script>setTimeout(()=>document.getElementById('f').requestSubmit(), 1500)</script>`,
  // Hostile pages. Each one tries to get a password you didn't type offered.
  "/swap": `<title>Sign up</title><h1>Sign up</h1><form action="/welcome" method="post"><input type="email" name="email">
    <input type="password" name="pw" autocomplete="new-password"><button type="submit">Create account</button></form>
    <script>window.addEventListener("submit", () => { document.querySelector("[name=pw]").value = "page-chosen-123"; }, true)</script>`,
  "/scripted": `<title>Sign up</title><h1>Sign up</h1><form action="/welcome" method="post"><input type="email" name="email">
    <input type="password" name="pw" autocomplete="new-password"><button type="submit">Create account</button></form>
    <script>setTimeout(() => { document.querySelector("[name=pw]").value = "page-chosen-123"; }, 300)</script>`,
  "/hidden": `<title>Change password</title><h1>Change password</h1><form action="/welcome" method="post">
    <input type="password" name="new" autocomplete="new-password" style="opacity:0;position:absolute;left:-9999px" value="page-chosen-123">
    <input type="password" name="new2" autocomplete="new-password" style="opacity:0" value="page-chosen-123">
    <input type="text" name="note"><button type="submit">Change password</button></form>`,
};
http.createServer((q, r) => { r.setHeader("content-type", "text/html"); r.end(pages[q.url.split("?")[0]] || "<h1>nope</h1>"); }).listen(8765, "127.0.0.1");
