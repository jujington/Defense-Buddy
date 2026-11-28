// ABA companion, in the page. It does nothing until you submit a form (a
// real click or Enter: forms a page script submits by itself are ignored). Then it
// reads that one form, and only if it's a sign-up or change-password form
// sends the new password to the extension's background (never to the page
// or the network) and asks you on the page whether to save it. It never
// listens to keys, never reads sign-in forms, and never reads other fields.
//
// Against a hostile page: a password field only counts if you typed (or
// pasted) into it yourself, it's visible, and it still holds what you
// typed when the form is sent. A page can't fill a field by script, hide a
// field, or swap the value just before submitting to get its own text
// offered as your password. While you type, only a hash of the field's
// value is kept (to notice a swap), never the text.
"use strict";

(function () {
  if (window.top !== window || window.__abaCompanion) return;
  window.__abaCompanion = true;
  const api = globalThis.browser || globalThis.chrome;

  function label(input) {
    const parts = [input.getAttribute("aria-label")];
    if (input.id) {
      const l = document.querySelector('label[for="' + CSS.escape(input.id) + '"]');
      if (l) parts.push(l.textContent);
    }
    const wrap = input.closest("label");
    if (wrap) parts.push(wrap.textContent);
    return parts.filter(Boolean).join(" ").slice(0, 200);
  }

  function describe(scope) {
    const inputs = Array.from(scope.querySelectorAll("input")).slice(0, 50);
    const fields = inputs.map((i) => ({
      // A password field that isn't yours is passed on as ignored.
      type: i.type === "password" && !yours(i) ? "ignored" : (i.type || "text").toLowerCase(),
      autocomplete: i.getAttribute("autocomplete") || "",
      name: i.name || "",
      id: i.id || "",
      placeholder: i.placeholder || "",
      label: label(i),
      value: (i.type === "password" && yours(i)) || i.type === "email" || i.type === "text" ? i.value : "",
    }));
    const heading = Array.from(document.querySelectorAll("h1,h2,title")).map((h) => h.textContent).join(" ");
    const text = (heading + " " + (scope.innerText || scope.textContent || "")).slice(0, 4000);
    return { url: location.href, text, fields };
  }

  function userJustActed() {
    const ua = navigator.userActivation;
    return !ua || ua.isActive;
  }

  // Fields you typed into: field → hash of the value after your last input.
  const typed = new WeakMap();
  function hash(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
    return (h >>> 0) + ":" + s.length;
  }
  document.addEventListener(
    "input",
    (e) => {
      const t = e.target;
      if (e.isTrusted && t && t.tagName === "INPUT" && t.type === "password") typed.set(t, hash(t.value));
    },
    true
  );
  function visible(el) {
    if (!el.getClientRects().length) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
      const cs = getComputedStyle(n);
      if (cs.visibility === "hidden" || cs.display === "none" || parseFloat(cs.opacity) < 0.1) return false;
    }
    return true;
  }
  // A password field the classifier may use: typed by you, visible, unchanged since.
  function yours(i) {
    return typed.get(i) === hash(i.value) && visible(i);
  }

  let last = 0;
  function onSubmit(scope) {
    if (!scope || Date.now() - last < 2000) return;
    if (!scope.querySelector('input[type="password"]')) return;
    const r = globalThis.ABAClassify.classify(describe(scope));
    if (!r) return;
    last = Date.now();
    api.runtime.sendMessage({ type: "captured", kind: r.kind, username: r.username, password: r.password }).then(
      (res) => res && res.show && banner(res),
      () => {}
    );
  }

  document.addEventListener(
    "submit",
    (e) => {
      // isTrusted alone isn't enough: a page script's form.requestSubmit()
      // fires a trusted submit event. Also require that you just clicked or
      // pressed a key on the page (the browser's user activation).
      if (e.isTrusted && userJustActed()) onSubmit(e.target);
    },
    true
  );
  // Script-driven sign-up pages often have no real form submit: a trusted
  // click on a button next to a filled-in password field counts too.
  document.addEventListener(
    "click",
    (e) => {
      if (!e.isTrusted) return;
      const b = e.target && e.target.closest && e.target.closest('button,input[type="submit"],[role="button"]');
      if (!b) return;
      const t = (b.textContent || b.value || "").toLowerCase();
      if (b.type !== "submit" && !/sign ?up|register|create|join|continue|next|save|change|update|submit|reset|confirm/.test(t)) return;
      onSubmit(b.form || b.closest("form") || document.body);
    },
    true
  );

  // A sign-up usually moves to another page before you can answer: the
  // background keeps the offer (at most 60 s) and this page asks for it.
  api.runtime.sendMessage({ type: "pending?" }).then((res) => res && res.show && banner(res), () => {});

  let open = null;
  function banner(info) {
    if (open) open.remove();
    const host = document.createElement("div");
    host.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647";
    const root = host.attachShadow({ mode: "closed" });
    const what = info.kind === "change" ? "Update this password in A Better Antivirus?" : "Save this new login to A Better Antivirus?";
    root.innerHTML =
      '<style>div{font:14px/1.4 system-ui,sans-serif;background:#111827;color:#f9fafb;border:1px solid #374151;border-radius:10px;padding:14px 16px;width:320px;box-shadow:0 8px 24px rgba(0,0,0,.35)}b{display:block;margin-bottom:4px}small{color:#9ca3af;display:block;margin-bottom:10px;word-break:break-all}button{font:inherit;border:0;border-radius:6px;padding:6px 10px;margin-right:6px;cursor:pointer;background:#374151;color:#f9fafb}button.go{background:#22c55e;color:#052e16;font-weight:600}</style>' +
      "<div><b></b><small></small><button class=go>Save to ABA</button><button class=no>Not now</button><button class=never>Never for this site</button></div>";
    root.querySelector("b").textContent = what;
    root.querySelector("small").textContent = (info.site || location.hostname) + (info.username ? " · " + info.username : "") + " — you'll approve it in ABA";
    const done = (msg) => {
      root.querySelector("div").textContent = msg;
      setTimeout(() => host.remove(), 4000);
    };
    const shown = Date.now();
    const send = (type) => (e) => {
      // A real click, and not in the first 600 ms: a page can't bait a click
      // on the spot where the banner is about to appear.
      if (!e.isTrusted || Date.now() - shown < 600) return;
      api.runtime.sendMessage({ type }).then(
        (res) => {
          if (type !== "save") return host.remove();
          done(res && res.ok ? "Sent to ABA. Approve it with: aba vault inbox" : "Not saved: " + ((res && res.error) || "ABA didn't answer"));
        },
        () => done("Not saved: the extension didn't answer")
      );
    };
    root.querySelector(".go").addEventListener("click", send("save"));
    root.querySelector(".no").addEventListener("click", send("dismiss"));
    root.querySelector(".never").addEventListener("click", send("never"));
    setTimeout(() => host.remove(), 60000);
    (document.body || document.documentElement).appendChild(host);
    open = host;
  }
})();
