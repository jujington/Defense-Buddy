// ABA companion: decides whether a form being submitted is a sign-up or a
// change-password form, from the form alone. Pure: no DOM, no network, so
// it's tested on its own (extension/test). Called only at submit time, with
// the values of that one form; sign-in forms are recognised and ignored.
"use strict";

(function (root) {
  const CHANGE = /change.{0,20}password|password.{0,20}change|update.{0,20}password|new password|reset.{0,20}password|passwort (ändern|zurücksetzen)|neues passwort|nouveau mot de passe|modifier.{0,20}mot de passe|cambiar.{0,20}contraseña|nueva contraseña/;
  const SIGNUP = /sign ?up|register|registration|create.{0,12}account|join now|get started|registrieren|konto erstellen|créer un compte|inscription|crear cuenta|regístrate/;
  const LOGIN = /log ?in|sign ?in|anmelden|einloggen|connexion|se connecter|iniciar sesión/;
  const NOT_A_PASSWORD = /cvv|cvc|card|pin\b|otp|one.?time|2fa|totp|security.?code|verification/;
  const OLD = /old|current|existing|actual|alt|ancien|aktuell/;
  const USER = /user|email|e-mail|login|account|mail|benutzer|identifiant|correo/;

  function words(f) {
    return [f.name, f.id, f.placeholder, f.label, f.autocomplete].filter(Boolean).join(" ").toLowerCase();
  }

  // desc: { url, text, fields: [{ type, autocomplete, name, id, placeholder, label, value }] }
  // returns null, or { kind: "new" | "change", username, password }
  function classify(desc) {
    if (!desc || !Array.isArray(desc.fields)) return null;
    const url = String(desc.url || "").toLowerCase();
    const text = String(desc.text || "").toLowerCase().slice(0, 4000);
    const hints = url + " " + text;
    const pw = desc.fields.filter(
      (f) => f && f.type === "password" && typeof f.value === "string" && f.value.length > 0 && !NOT_A_PASSWORD.test(words(f))
    );
    if (pw.length === 0 || pw.length > 4) return null;
    const ac = (f) => String(f.autocomplete || "").toLowerCase();
    const isCurrent = (f) => ac(f).includes("current-password") || OLD.test(words(f));
    const isNew = (f) => ac(f).includes("new-password") || /new|neu|nouveau|nueva|confirm|repeat|again|retype|verify/.test(words(f));
    const changeHint = CHANGE.test(hints);
    const signupHint = SIGNUP.test(hints);
    const loginHint = LOGIN.test(hints);

    let kind = null;
    let password = null;
    const current = pw.filter(isCurrent);
    const fresh = pw.filter((f) => !isCurrent(f));
    const values = fresh.map((f) => f.value);
    const repeated = values.find((v, i) => values.indexOf(v) !== i);

    if (current.length >= 1 && fresh.length >= 1) {
      // current + new (+ confirm): a change form.
      const nv = repeated || (fresh.length === 1 ? fresh[0].value : null);
      if (nv && nv !== current[0].value) {
        kind = "change";
        password = nv;
      }
    } else if (pw.length >= 3) {
      // three without labels: the odd one out is the current password.
      const all = pw.map((f) => f.value);
      const rep = all.find((v, i) => all.indexOf(v) !== i);
      const odd = all.filter((v) => v !== rep);
      if (rep && odd.length === 1) {
        kind = "change";
        password = rep;
      }
    } else if (pw.length === 2) {
      if (pw[0].value === pw[1].value) {
        // new + confirm: a reset/change form, or a sign-up.
        password = pw[0].value;
        if (changeHint && !signupHint) kind = "change";
        else if (signupHint || hasUser(desc.fields)) kind = "new";
        else if (changeHint) kind = "change";
      }
    } else {
      const f = pw[0];
      if (ac(f).includes("current-password")) return null; // a sign-in form
      if (ac(f).includes("new-password") || isNew(f)) {
        password = f.value;
        if (changeHint && !signupHint) kind = "change";
        else if (signupHint || (hasUser(desc.fields) && !loginHint)) kind = "new";
      } else if (signupHint && !loginHint) {
        password = f.value;
        kind = "new";
      }
    }
    if (!kind || !password || password.length < 4 || password.length > 1024) return null;
    return { kind, username: username(desc.fields), password };
  }

  function userFields(fields) {
    return fields.filter((f) => {
      if (!f || f.type === "password" || f.type === "hidden" || f.type === "checkbox" || f.type === "radio" || f.type === "submit") return false;
      const a = String(f.autocomplete || "").toLowerCase();
      return a.includes("username") || a.includes("email") || f.type === "email" || USER.test(words(f));
    });
  }
  function hasUser(fields) {
    return userFields(fields).some((f) => typeof f.value === "string" && f.value.trim() !== "");
  }
  function username(fields) {
    const us = userFields(fields).filter((f) => typeof f.value === "string" && f.value.trim() !== "");
    const pick = us.find((f) => String(f.autocomplete || "").includes("username")) || us.find((f) => f.type === "email") || us[0];
    return pick ? pick.value.trim().slice(0, 512) : "";
  }

  const api = { classify };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.ABAClassify = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
