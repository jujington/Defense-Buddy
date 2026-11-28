"use strict";
const test = require("node:test");
const assert = require("node:assert");
const { classify } = require("../src/classify.js");

const f = (type, extra = {}) => ({ type, autocomplete: "", name: "", id: "", placeholder: "", label: "", value: "", ...extra });
const pw = (value, extra) => f("password", { value, ...extra });

const cases = [
  // sign-in forms: never captured
  ["login, autocomplete", { url: "https://x.example/login", text: "Sign in", fields: [f("email", { value: "a@b.c" }), pw("hunter22", { autocomplete: "current-password" })] }, null],
  ["login, no hints", { url: "https://x.example/", text: "Log in", fields: [f("text", { name: "user", value: "me" }), pw("hunter22", { name: "pass" })] }, null],
  ["login, bare", { url: "https://x.example/", text: "", fields: [pw("hunter22")] }, null],
  // sign-ups
  ["signup, autocomplete", { url: "https://x.example/join", text: "Create account", fields: [f("email", { value: "a@b.c" }), pw("N3w-pass-123", { autocomplete: "new-password" })] }, { kind: "new", username: "a@b.c", password: "N3w-pass-123" }],
  ["signup, confirm", { url: "https://x.example/r", text: "", fields: [f("text", { name: "username", value: "neo" }), pw("abcd1234!"), pw("abcd1234!")] }, { kind: "new", username: "neo", password: "abcd1234!" }],
  ["signup, hint only", { url: "https://x.example/", text: "Sign up for free", fields: [f("email", { value: "a@b.c" }), pw("abcd1234!", { name: "pw" })] }, { kind: "new", username: "a@b.c", password: "abcd1234!" }],
  ["signup, mismatched confirm", { url: "https://x.example/register", text: "Register", fields: [f("email", { value: "a@b.c" }), pw("abcd1234!"), pw("abcd1234?")] }, null],
  ["signup, German", { url: "https://x.example/", text: "Konto erstellen", fields: [f("email", { value: "a@b.c" }), pw("Geheim-1234", { autocomplete: "new-password" })] }, { kind: "new", username: "a@b.c", password: "Geheim-1234" }],
  // changes
  ["change, autocomplete", { url: "https://x.example/settings", text: "Change password", fields: [pw("old-pass-1", { autocomplete: "current-password" }), pw("new-pass-2", { autocomplete: "new-password" }), pw("new-pass-2", { autocomplete: "new-password" })] }, { kind: "change", username: "", password: "new-pass-2" }],
  ["change, names", { url: "https://x.example/a", text: "", fields: [pw("old-pass-1", { name: "oldPassword" }), pw("new-pass-2", { name: "newPassword" })] }, { kind: "change", username: "", password: "new-pass-2" }],
  ["change, unlabelled three", { url: "https://x.example/a", text: "", fields: [pw("old-pass-1"), pw("new-pass-2"), pw("new-pass-2")] }, { kind: "change", username: "", password: "new-pass-2" }],
  ["reset, two equal", { url: "https://x.example/reset-password", text: "Choose a new password", fields: [pw("new-pass-2"), pw("new-pass-2")] }, { kind: "change", username: "", password: "new-pass-2" }],
  ["change, same as old", { url: "https://x.example/a", text: "Change password", fields: [pw("same-1234", { autocomplete: "current-password" }), pw("same-1234", { autocomplete: "new-password" })] }, null],
  ["change with username", { url: "https://x.example/a", text: "Update password", fields: [f("text", { autocomplete: "username", value: "neo" }), pw("o-1234567", { autocomplete: "current-password" }), pw("n-1234567", { autocomplete: "new-password" })] }, { kind: "change", username: "neo", password: "n-1234567" }],
  // not passwords
  ["card cvc", { url: "https://shop.example/pay", text: "Pay", fields: [pw("123", { name: "cvc" })] }, null],
  ["otp", { url: "https://x.example/2fa", text: "Enter the code", fields: [pw("482913", { name: "otp", autocomplete: "one-time-code" })] }, null],
  ["empty password", { url: "https://x.example/join", text: "Sign up", fields: [f("email", { value: "a@b.c" }), pw("", { autocomplete: "new-password" })] }, null],
  ["no password field", { url: "https://x.example/join", text: "Sign up", fields: [f("email", { value: "a@b.c" })] }, null],
  ["too short", { url: "https://x.example/join", text: "Sign up", fields: [pw("abc", { autocomplete: "new-password" })] }, null],
  ["junk", null, null],
  ["junk fields", { fields: "nope" }, null],
];

for (const [name, desc, want] of cases) {
  test(name, () => assert.deepStrictEqual(classify(desc), want));
}
