"use strict";
const api = globalThis.browser || globalThis.chrome;
const SITES = ["https://*/*", "http://*/*"];
const $ = (id) => document.getElementById(id);

async function refresh() {
  const s = await api.runtime.sendMessage({ type: "status" });
  const host = $("host");
  if (!s.host || !s.host.ok) {
    host.textContent = (s.host && s.host.error) || "ABA didn't answer.";
    host.className = "bad";
    return;
  }
  host.textContent = s.host.vault ? "Connected to ABA on this computer." : "Connected, but no vault yet: run aba vault init.";
  host.className = s.host.vault ? "ok" : "bad";
  if (s.host.waiting) host.textContent += " " + s.host.waiting + " waiting in aba vault inbox.";
  $("pair").hidden = s.paired;
  $("on").hidden = !s.paired;
  const active = s.enabled && s.granted;
  $("state").textContent = active ? "On: offering to save new logins." : "Off.";
  $("state").className = active ? "ok" : "dim";
  $("toggle").textContent = active ? "Turn off" : "Turn on (asks to see the sites you visit)";
  $("toggle").dataset.on = active ? "1" : "";
  $("never").textContent = s.never.length ? "Never offered on: " + s.never.join(", ") : "";
}

$("pairgo").addEventListener("click", async () => {
  const r = await api.runtime.sendMessage({ type: "pair", code: $("code").value });
  $("pairmsg").textContent = r.ok ? "Paired." : r.error;
  $("pairmsg").className = r.ok ? "ok" : "bad";
  refresh();
});
$("toggle").addEventListener("click", async () => {
  if ($("toggle").dataset.on) {
    await api.runtime.sendMessage({ type: "enable", on: false });
    await api.permissions.remove({ origins: SITES });
  } else {
    // Asked here, on your click: the browser shows its own permission prompt.
    const ok = await api.permissions.request({ origins: SITES });
    if (!ok) return;
    await api.runtime.sendMessage({ type: "enable", on: true });
  }
  refresh();
});
$("unpair").addEventListener("click", async () => {
  await api.runtime.sendMessage({ type: "unpair" });
  refresh();
});
refresh();
