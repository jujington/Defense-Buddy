// ABA companion, background. Holds a captured login for at most 60 s while
// it asks you, and sends it to ABA on this computer (native messaging) only
// when you click Save. Nothing goes to any server.
"use strict";

const api = globalThis.browser || globalThis.chrome;
const HOST = "com.abetterantivirus.companion";
const HOLD_MS = 60000;
const SCRIPT_ID = "aba-forms";
const SITES = ["https://*/*", "http://*/*"];
const browserName = typeof globalThis.browser !== "undefined" && navigator.userAgent.includes("Firefox") ? "firefox" : navigator.userAgent.includes("Edg/") ? "edge" : "chrome";

const pending = new Map(); // tab id → { kind, username, password, url, site, timer }

function site(u) {
  try {
    const h = new URL(u).hostname;
    if (/^[\d.]+$/.test(h) || h.includes(":") || h.startsWith("[")) return h;
    const p = h.split(".");
    return p.length > 2 ? p.slice(-2).join(".") : h;
  } catch {
    return "";
  }
}

function drop(tab) {
  const p = pending.get(tab);
  if (p) {
    clearTimeout(p.timer);
    p.password = "";
    pending.delete(tab);
  }
}

async function settings() {
  const s = await api.storage.local.get({ pairKey: "", never: [], enabled: false });
  return s;
}

function hex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}
function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

async function mac(keyHex, id, ts, body) {
  const key = await crypto.subtle.importKey("raw", unhex(keyHex), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("aba-offer\n" + id + "\n" + ts + "\n" + body));
  return hex(sig);
}

function native(msg) {
  return api.runtime.sendNativeMessage(HOST, msg);
}

async function save(tab) {
  const p = pending.get(tab);
  if (!p) return { ok: false, error: "it was held for 60 s and has been forgotten" };
  const s = await settings();
  if (!s.pairKey) return { ok: false, error: "not paired with ABA (click the ABA icon)" };
  const body = JSON.stringify({ kind: p.kind, url: p.url, username: p.username, password: p.password, browser: browserName });
  drop(tab);
  const id = hex(crypto.getRandomValues(new Uint8Array(16)));
  const ts = Date.now();
  try {
    const res = await native({ type: "offer", id, ts, body, mac: await mac(s.pairKey, id, ts, body) });
    return res && res.ok ? { ok: true } : { ok: false, error: (res && res.error) || "no answer" };
  } catch (e) {
    return { ok: false, error: "ABA isn't reachable (run aba vault extension install)" };
  }
}

async function registerScripts() {
  const s = await settings();
  const granted = await api.permissions.contains({ origins: SITES });
  const have = await api.scripting.getRegisteredContentScripts({ ids: [SCRIPT_ID] }).catch(() => []);
  if (s.enabled && granted && s.pairKey) {
    if (have.length === 0) {
      await api.scripting.registerContentScripts([{ id: SCRIPT_ID, matches: SITES, js: ["classify.js", "content.js"], runAt: "document_idle", allFrames: false }]);
    }
  } else if (have.length > 0) {
    await api.scripting.unregisterContentScripts({ ids: [SCRIPT_ID] });
  }
}

api.runtime.onInstalled.addListener(() => registerScripts());
api.runtime.onStartup.addListener(() => registerScripts());
api.tabs && api.tabs.onRemoved.addListener((tab) => drop(tab));
api.permissions.onRemoved.addListener(() => registerScripts());
// Chrome can close the popup while its permission prompt is up, so turning
// on also happens here, when the permission you granted arrives.
api.permissions.onAdded.addListener(async (p) => {
  if (p.origins && SITES.every((o) => p.origins.includes(o))) {
    await api.storage.local.set({ enabled: true });
    registerScripts();
  }
});

api.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    // From a page (content script): only about its own tab, and the address
    // is the browser's, not anything the page said.
    const fromExtension = sender.id === api.runtime.id && typeof sender.url === "string" && sender.url.startsWith(api.runtime.getURL(""));
    if (sender.tab && !fromExtension) {
      const tab = sender.tab.id;
      const url = sender.url || sender.tab.url || "";
      if (!/^https?:/.test(url)) return { show: false };
      const s = await settings();
      if (!s.enabled || !s.pairKey || s.never.includes(site(url))) return { show: false };
      switch (msg && msg.type) {
        case "captured": {
          if (!["new", "change"].includes(msg.kind) || typeof msg.password !== "string" || msg.password.length > 1024) return { show: false };
          drop(tab);
          const p = { kind: msg.kind, username: String(msg.username || "").slice(0, 512), password: msg.password, url: url.split("#")[0].slice(0, 2048), site: new URL(url).hostname };
          p.timer = setTimeout(() => drop(tab), HOLD_MS);
          pending.set(tab, p);
          return { show: true, kind: p.kind, site: p.site, username: p.username };
        }
        case "pending?": {
          const p = pending.get(tab);
          if (!p || site(p.url) !== site(url)) return { show: false };
          return { show: true, kind: p.kind, site: p.site, username: p.username };
        }
        case "save":
          return save(tab);
        case "dismiss":
          drop(tab);
          return { ok: true };
        case "never": {
          const p = pending.get(tab);
          drop(tab);
          const never = Array.from(new Set([...s.never, site((p && p.url) || url)])).slice(-500);
          await api.storage.local.set({ never });
          return { ok: true };
        }
      }
      return { show: false };
    }
    // From the popup (an extension page).
    if (!fromExtension) return { ok: false };
    switch (msg && msg.type) {
      case "status": {
        const s = await settings();
        const granted = await api.permissions.contains({ origins: SITES });
        let host = null;
        try {
          host = await native({ type: "hello" });
        } catch (e) {
          host = { ok: false, error: "ABA isn't registered with this browser: run aba vault extension install" };
        }
        return { enabled: s.enabled, paired: !!s.pairKey && !!(host && host.paired), granted, host, never: s.never };
      }
      case "pair": {
        try {
          const res = await native({ type: "pair", code: String(msg.code || "").slice(0, 40) });
          if (res && res.ok && /^[0-9a-f]{64}$/.test(res.key)) {
            await api.storage.local.set({ pairKey: res.key });
            await registerScripts();
            return { ok: true };
          }
          return { ok: false, error: (res && res.error) || "no answer" };
        } catch (e) {
          return { ok: false, error: "ABA isn't registered with this browser: run aba vault extension install" };
        }
      }
      case "enable":
        await api.storage.local.set({ enabled: !!msg.on });
        await registerScripts();
        return { ok: true };
      case "forget-never":
        await api.storage.local.set({ never: [] });
        return { ok: true };
      case "unpair":
        await api.storage.local.set({ pairKey: "", enabled: false });
        await registerScripts();
        return { ok: true };
    }
    return { ok: false };
  })().then(reply, (e) => reply({ ok: false, error: String(e) }));
  return true;
});
