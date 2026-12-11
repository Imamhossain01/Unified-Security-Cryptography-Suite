"use strict";
/* =====================================================================
   Unified Security & Cryptography Suite
   Sections: 0 Helpers · 1 Navigation · 2 Auth · 3 Encryption
             4 Authenticator · 5 Password analyzer · 6 Boot
   ===================================================================== */

/* ---------- 0. Helpers ---------- */
const $ = (id) => document.getElementById(id);
const te = new TextEncoder(), td = new TextDecoder();
const subtle = crypto.subtle;

const toB64 = (buf) => {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
};
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const say = (el, text, kind = "") => { el.textContent = text; el.className = "msg " + kind; };

function fmtNum(n) { return n < 1e9 ? Math.round(n).toLocaleString() : n.toExponential(2).replace("e+", " × 10^"); }

function formatDuration(sec) {
  if (sec < 0.001) return "instantly";
  const units = [["years", 31557600], ["days", 86400], ["hours", 3600], ["minutes", 60], ["seconds", 1]];
  if (sec > 31557600 * 1e9) return "longer than the age of the universe";
  for (const [name, size] of units) if (sec >= size) return `${(sec / size).toLocaleString(undefined, { maximumFractionDigits: 1 })} ${name}`;
  return "under a second";
}

/* ---------- 1. Navigation ---------- */
const App = { user: null, loginTime: 0, timers: {} };

function show(view) {
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + view));
  if (view !== "totp") clearInterval(App.timers.totp);
  if (view !== "pwd") Brute.stop();
  if (view === "totp") Totp.start();
  window.scrollTo(0, 0);
}

document.addEventListener("click", (e) => {
  const go = e.target.closest("[data-go]");
  if (go) show(go.dataset.go);
});

/* ---------- 2. Authentication ---------- */
const Auth = {
  mode: "signin",
  users: () => JSON.parse(localStorage.getItem("ucs_users") || "{}"),
  async hash(pass, salt) { return toHex(await subtle.digest("SHA-256", te.encode(salt + pass))); },

  setMode(mode) {
    this.mode = mode;
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.auth === mode));
    $("auth-submit").textContent = mode === "signin" ? "Sign in" : "Create account";
    say($("auth-msg"), "");
  },

  async submit() {
    const name = $("auth-user").value.trim().toLowerCase(), pass = $("auth-pass").value;
    const users = this.users(), msg = $("auth-msg");
    if (name.length < 3 || pass.length < 6) return say(msg, "Use a username of 3+ characters and a password of 6+.", "err");

    if (this.mode === "register") {
      if (users[name]) return say(msg, "That username is taken. Pick another or sign in.", "err");
      const salt = toHex(crypto.getRandomValues(new Uint8Array(16)));
      users[name] = { salt, hash: await this.hash(pass, salt) };
      localStorage.setItem("ucs_users", JSON.stringify(users));
    } else {
      const u = users[name];
      if (!u || u.hash !== (await this.hash(pass, u.salt))) return say(msg, "Username or password is incorrect.", "err");
    }
    App.user = name; App.loginTime = Date.now();
    App.secret = toHex(crypto.getRandomValues(new Uint8Array(16))); // hidden per-session secret
    $("who").textContent = `Signed in as ${name}`;
    $("auth-pass").value = "";
    show("menu");
  },

  logout() {
    App.user = null; Crypt.reset(); $("pw-input").value = ""; PwdUI.update();
    this.setMode("signin"); show("auth");
  },
};

/* ---------- 3. Encryption ---------- */
const Crypt = {
  layers: [],      // [{ label, keys:[{name,value}], secret:{...}, oneWay }]
  current: "",     // text produced by the latest layer

  // --- primitives ---
  async aesEncrypt(text) {
    const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, te.encode(text));
    return { out: toB64(iv) + ":" + toB64(ct), key: toB64(await subtle.exportKey("raw", key)) };
  },
  async aesDecrypt(text, keyB64) {
    const [iv, ct] = text.split(":").map(fromB64);
    const key = await subtle.importKey("raw", fromB64(keyB64), "AES-GCM", false, ["decrypt"]);
    return td.decode(await subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
  },
  async rsaPair() {
    const pair = await subtle.generateKey(
      { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true, ["encrypt", "decrypt"]);
    return { pub: pair.publicKey, jwk: await subtle.exportKey("jwk", pair.privateKey) };
  },
  // RSA-OAEP only fits ~190 bytes, so longer text is split into chunks
  async rsaEncrypt(text, pub) {
    const parts = text.match(/[\s\S]{1,150}/g) || [""];
    const out = [];
    for (const p of parts) out.push(toB64(await subtle.encrypt({ name: "RSA-OAEP" }, pub, te.encode(p))));
    return out.join(".");
  },
  async rsaDecrypt(text, jwk) {
    const priv = await subtle.importKey("jwk", jwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]);
    let out = "";
    for (const c of text.split(".")) out += td.decode(await subtle.decrypt({ name: "RSA-OAEP" }, priv, fromB64(c)));
    return out;
  },
  rsaKeyEntry: (jwk) => ({ name: "RSA private key (n, d)", value: JSON.stringify({ n: jwk.n, d: jwk.d, e: jwk.e }) }),

  // --- classical ciphers (letters only; other characters pass through) ---
  classic: {
    shift: (t, k) => t.replace(/[a-z]/gi, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode((((c.charCodeAt(0) - b + k) % 26) + 26) % 26 + b); }),
    vig(t, key, dir) {
      let i = 0;
      return t.replace(/[a-z]/gi, (c) => {
        const b = c <= "Z" ? 65 : 97, k = key[i++ % key.length].toLowerCase().charCodeAt(0) - 97;
        return String.fromCharCode((((c.charCodeAt(0) - b + dir * k) % 26) + 26) % 26 + b);
      });
    },
    atbash: (t) => t.replace(/[a-z]/gi, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode(b + 25 - (c.charCodeAt(0) - b)); }),
    railOrder(n, r) {
      const rails = []; let rail = 0, dir = 1;
      for (let i = 0; i < n; i++) { rails.push(rail); if (rail === 0) dir = 1; else if (rail === r - 1) dir = -1; rail += dir; }
      return [...rails.keys()].sort((x, y) => rails[x] - rails[y] || x - y);
    },
    rail(t, r, dec) {
      const order = this.railOrder(t.length, r), out = new Array(t.length);
      if (!dec) return order.map((i) => t[i]).join("");
      order.forEach((pos, j) => { out[pos] = t[j]; });
      return out.join("");
    },
    colOrder: (key) => [...key.toLowerCase()].map((ch, i) => [ch, i]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] - b[1])).map((x) => x[1]),
    columnar(t, key, dec) {
      const cols = key.length, out = new Array(t.length); let p = 0, res = "";
      for (const c of this.colOrder(key)) for (let i = c; i < t.length; i += cols) { if (dec) out[i] = t[p++]; else res += t[i]; }
      return dec ? out.join("") : res;
    },
  },
  WORDS: ["cipher", "matrix", "vector", "shadow", "binary", "neural"],
  rand: (n) => 1 + Math.floor(Math.random() * n),
  // validates the key box (or invents a key when empty) for a classical method
  classicKey(id, raw, len) {
    const word = (min) => {
      const w = raw || this.WORDS[Math.floor(Math.random() * this.WORDS.length)];
      if (!/^[a-z]+$/i.test(w) || w.length < min) throw new Error(`Key must be letters only, ${min}+ characters.`);
      return w;
    };
    const num = (lo, hi) => {
      const n = raw ? Number(raw) : lo + Math.floor(Math.random() * (hi - lo + 1));
      if (!Number.isInteger(n) || n < lo || n > hi) throw new Error(`Key must be a whole number from ${lo} to ${hi}.`);
      return n;
    };
    return { caesar: () => num(1, 25), railfence: () => {
      if (len < 3) throw new Error("Rail fence needs a message of at least 3 characters.");
      return num(2, Math.min(10, len - 1)); // rails >= message length would leave the text unchanged
    }, vigenere: () => word(2), columnar: () => word(3), atbash: () => "none" }[id]();
  },
  CLASSIC_LABELS: { caesar: "Caesar", vigenere: "Vigenère", atbash: "Atbash", railfence: "Rail fence", columnar: "Columnar transposition" },
  CLASSIC_KEYNAME: { caesar: "Shift", vigenere: "Keyword", atbash: "Key (none needed)", railfence: "Rails", columnar: "Keyword" },

  // --- one method = one layer ---
  methods: {
    async aes(text) {
      const r = await Crypt.aesEncrypt(text);
      return { out: r.out, id: "aes", label: "Symmetric · AES-256-GCM", keys: [{ name: "Secret key", value: r.key }], secret: { aes: r.key } };
    },
    async rsa(text) {
      const { pub, jwk } = await Crypt.rsaPair();
      return { out: await Crypt.rsaEncrypt(text, pub), id: "rsa", label: "Asymmetric · RSA-2048", keys: [Crypt.rsaKeyEntry(jwk)], secret: { jwk } };
    },
    async hybrid(text) {
      const a = await Crypt.aesEncrypt(text), { pub, jwk } = await Crypt.rsaPair();
      const wrapped = await Crypt.rsaEncrypt(a.key, pub);
      return { out: wrapped + "|" + a.out, id: "hybrid", label: "Hybrid · AES + RSA", keys: [{ name: "Session key", value: a.key }, Crypt.rsaKeyEntry(jwk)], secret: { jwk } };
    },
    async double(text) {
      const a = await Crypt.aesEncrypt(text), { pub, jwk } = await Crypt.rsaPair();
      return { out: await Crypt.rsaEncrypt(a.out, pub), id: "double", label: "Double · AES then RSA", keys: [{ name: "Stage 1 secret key", value: a.key }, Crypt.rsaKeyEntry(jwk)], secret: { aes: a.key, jwk } };
    },
  },

  classicLayer(id, text, raw) {
    const C = this.classic, key = this.classicKey(id, raw, text.length);
    const out = { caesar: () => C.shift(text, key), vigenere: () => C.vig(text, key, 1), atbash: () => C.atbash(text),
                  railfence: () => C.rail(text, key, false), columnar: () => C.columnar(text, key, false) }[id]();
    return { out, id, label: "Classical · " + this.CLASSIC_LABELS[id], keys: [{ name: this.CLASSIC_KEYNAME[id], value: String(key) }], secret: { key } };
  },

  async encryptLayer(id, text, raw) {
    return this.methods[id] ? this.methods[id](text) : this.classicLayer(id, text, raw);
  },

  async decryptLayer(layer, text) {
    const s = layer.secret, C = this.classic;
    switch (layer.id) {
      case "aes": return this.aesDecrypt(text, s.aes);
      case "rsa": return this.rsaDecrypt(text, s.jwk);
      case "hybrid": { const [w, body] = text.split("|"); return this.aesDecrypt(body, await this.rsaDecrypt(w, s.jwk)); }
      case "double": return this.aesDecrypt(await this.rsaDecrypt(text, s.jwk), s.aes);
      case "caesar": return C.shift(text, -s.key);
      case "vigenere": return C.vig(text, s.key, -1);
      case "atbash": return C.atbash(text);
      case "railfence": return C.rail(text, s.key, true);
      case "columnar": return C.columnar(text, s.key, true);
    }
  },

  // --- UI actions ---
  async apply() {
    const msg = $("enc-msg"), source = this.layers.length ? this.current : $("enc-input").value;
    if (!source) return say(msg, "Enter a message first.", "err");
    say(msg, "Working…");
    try {
      const { out, ...layer } = await this.encryptLayer($("enc-method").value, source, $("enc-key").value.trim());
      this.layers.push(layer); this.current = out;
      say(msg, `Layer ${this.layers.length} added.`, "ok");
    } catch (err) { say(msg, "Encryption failed: " + err.message, "err"); }
    this.render();
  },

  async stepBack() {
    const msg = $("enc-msg"), layer = this.layers.at(-1);
    if (!layer) return say(msg, "Nothing to decrypt yet.", "err");
    try {
      this.current = await this.decryptLayer(layer, this.current);
      this.layers.pop();
      say(msg, this.layers.length ? `Removed one layer. ${this.layers.length} left.` : "All layers removed. This is your original message.", "ok");
    } catch (err) { say(msg, "Decryption failed: " + err.message, "err"); }
    this.render();
  },

  reset() { this.layers = []; this.current = ""; $("enc-input").value = ""; say($("enc-msg"), ""); this.render(); },

  render() {
    $("enc-output").value = this.current;
    const list = $("key-list");
    list.innerHTML = "";
    if (!this.layers.length) { list.innerHTML = '<li class="muted">No layers yet.</li>'; return; }
    this.layers.forEach((l) => {
      const li = document.createElement("li");
      li.innerHTML = `<span class="m"></span>` + l.keys.map(() => "<code></code>").join("");
      li.querySelector(".m").textContent = l.label;
      li.querySelectorAll("code").forEach((c, i) => { c.textContent = `${l.keys[i].name}: ${l.keys[i].value}`; });
      list.appendChild(li);
    });
  },
};

/* ---------- 4. Authenticator ----------
   Rule: mix three things, scramble them with SHA-256, keep 6 digits.
     1. login time (seconds)
     2. step = how many 30-second windows have passed since login
     3. a hidden random secret made at login
   The scramble means consecutive codes look unrelated, and nobody can guess the next
   one without the secret. */
const Totp = {
  STEP: 30,
  stepAt: (now) => Math.floor((now - App.loginTime) / (Totp.STEP * 1000)),
  async code(step) {
    const mixed = `${Math.floor(App.loginTime / 1000)}:${step}:${App.secret}`;
    const hash = new DataView(await subtle.digest("SHA-256", te.encode(mixed)));
    return String(hash.getUint32(0) % 1_000_000).padStart(6, "0");
  },
  async tick() {
    const now = Date.now(), elapsed = (now - App.loginTime) / 1000, left = this.STEP - (elapsed % this.STEP);
    $("totp-left").textContent = Math.ceil(left);
    $("totp-bar").style.width = (left / this.STEP) * 100 + "%";
    $("totp-code").textContent = await this.code(this.stepAt(now));
  },
  start() {
    $("totp-login").textContent = new Date(App.loginTime).toLocaleTimeString();
    this.tick(); clearInterval(App.timers.totp);
    App.timers.totp = setInterval(() => this.tick(), 250);
  },
  async verify(value) {
    const msg = $("totp-msg");
    if (value.length < 6) return say(msg, "");
    const step = this.stepAt(Date.now());
    if (value === (await this.code(step))) say(msg, "Valid code.", "ok");
    else if (step > 0 && value === (await this.code(step - 1))) say(msg, "Expired. That code was replaced.", "err");
    else say(msg, "Invalid code.", "err");
  },
};

/* ---------- 5. Password analyzer ---------- */
const DEFAULT_RULES = {
  minLength: 8, recommendedLength: 12, maxRepeat: 3, sequenceMinLength: 4, guessesPerSecond: 1e10, penaltyPerFailedRule: 4,
  riskLevels: [{ max: 25, label: "Critical" }, { max: 50, label: "High" }, { max: 75, label: "Medium" }, { max: 101, label: "Low" }],
  sequences: ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"],
};
const Data = { rules: DEFAULT_RULES, common: new Set(), leaked: new Set() };

async function loadData() {
  const get = async (file, fallback) => { try { return await (await fetch(file)).json(); } catch { return fallback; } };
  Data.rules = { ...DEFAULT_RULES, ...(await get("Rule_based.json", {})) };
  Data.common = new Set((await get("Common_Password.json", [])).map((p) => String(p).toLowerCase()));
  Data.leaked = new Set((await get("Leaked_Password.json", [])).map((p) => String(p).toLowerCase()));
}

/* Measures how many guesses per second this browser really makes (same loop as the real attack). */
const Bench = {
  rate: 5e7,
  run(ms = 150) {
    const base = 68, n = 6, last = n - 1, digits = new Int32Array(n), goal = new Int32Array(n).fill(base - 1);
    let count = 0;
    const t0 = performance.now();
    while (performance.now() - t0 < ms) {
      for (let b = 0; b < 2000; b++) {
        let ok = true;
        for (let j = 0; j < last; j++) if (digits[j] !== goal[j]) { ok = false; break; }
        for (let d = 0; d < base; d++) { count++; if (ok && d === goal[last]) break; }
        let j = last - 1;
        for (; j >= 0; j--) { if (++digits[j] < base) break; digits[j] = 0; }
        if (j < 0) break;
      }
    }
    this.rate = count / ((performance.now() - t0) / 1000);
  },
};

const Pwd = {
  classes(pw) {
    return [
      { name: "lowercase letters", size: 26, ok: /[a-z]/.test(pw) },
      { name: "uppercase letters", size: 26, ok: /[A-Z]/.test(pw) },
      { name: "digits", size: 10, ok: /\d/.test(pw) },
      { name: "symbols", size: 32, ok: /[^A-Za-z0-9]/.test(pw) },
    ];
  },
  hasSequence(pw, len = Data.rules.sequenceMinLength) {
    const low = pw.toLowerCase();
    return Data.rules.sequences.some((seq) => {
      for (let i = 0; i + len <= seq.length; i++) {
        const part = seq.slice(i, i + len);
        if (low.includes(part) || low.includes([...part].reverse().join(""))) return true;
      }
      return false;
    });
  },
  analyze(pw) {
    const R = Data.rules, cls = this.classes(pw);
    const pool = cls.filter((c) => c.ok).reduce((a, c) => a + c.size, 0);
    const entropy = pw ? pw.length * Math.log2(pool || 1) : 0;
    const combos = pw ? Math.pow(pool || 1, pw.length) : 0; // every combination, worst case
    const low = pw.toLowerCase();
    const isCommon = Data.common.has(low), isLeaked = Data.leaked.has(low);

    const checks = [
      { text: `At least ${R.minLength} characters`, pass: pw.length >= R.minLength },
      { text: `${R.recommendedLength}+ characters is stronger`, pass: pw.length >= R.recommendedLength },
      { text: "Uses upper and lower case", pass: cls[0].ok && cls[1].ok },
      { text: "Includes a digit", pass: cls[2].ok },
      { text: "Includes a symbol", pass: cls[3].ok },
      { text: `No character repeated ${R.maxRepeat}+ times in a row`, pass: !new RegExp(`(.)\\1{${R.maxRepeat - 1},}`).test(pw) },
      { text: "No keyboard or number sequence", pass: !this.hasSequence(pw) },
    ];

    let score = Math.min(100, (entropy / 90) * 100);
    score -= checks.filter((c) => !c.pass).length * R.penaltyPerFailedRule;
    if (isCommon || isLeaked) score = Math.min(score, 5);
    score = pw ? Math.max(0, Math.round(score)) : 0;

    const tips = [];
    if (pw.length < R.recommendedLength) tips.push(`Make it at least ${R.recommendedLength} characters. Length adds the most strength.`);
    cls.filter((c) => !c.ok).forEach((c) => tips.push(`Add ${c.name}.`));
    if (!checks[5].pass) tips.push("Avoid repeating the same character.");
    if (!checks[6].pass) tips.push("Avoid patterns like “qwerty” or “1234”.");
    if (isCommon || isLeaked) tips.push("Pick something new. Attackers try known passwords first.");
    if (!tips.length) tips.push("Looks strong. Use it for one account only and store it in a password manager.");

    return { checks, pool, score, entropy, combos, isCommon, isLeaked, tips };
  },
  RISK_COLORS: { Critical: "var(--bad)", High: "var(--bad)", Medium: "var(--warn)", Low: "var(--good)" },
  risk(score) {
    const lvl = Data.rules.riskLevels.find((l) => score < l.max) || Data.rules.riskLevels.at(-1);
    return { label: lvl.label, color: this.RISK_COLORS[lvl.label] || "var(--warn)" };
  },
};

const PwdUI = {
  update() {
    const pw = $("pw-input").value, r = Pwd.analyze(pw);
    const risk = pw ? Pwd.risk(r.score) : { label: "–", color: "var(--line)" };

    $("pw-checks").innerHTML = pw ? r.checks.map((c) => `<li class="${c.pass ? "pass" : ""}">${c.text}</li>`).join("") : "";
    $("pw-alerts").innerHTML = [
      r.isLeaked && "This password appears in a leaked-password list.",
      r.isCommon && "This password is on the common-password list.",
    ].filter(Boolean).map((t) => `<div class="alert">${t}</div>`).join("");
    $("pw-tips").innerHTML = pw ? r.tips.map((t) => `<li>${t}</li>`).join("") : '<li class="muted">Type a password to get advice.</li>';

    $("risk-label").textContent = "Risk: " + risk.label;
    $("risk-score").textContent = `Score ${r.score} / 100`;
    $("g-arc").style.strokeDasharray = `${r.score} 100`;
    $("g-arc").style.stroke = risk.color;
    $("g-needle").style.transform = `rotate(${-90 + r.score * 1.8}deg)`;
    $("st-entropy").textContent = pw ? r.entropy.toFixed(1) + " bits" : "–";
    $("st-browser").textContent = pw ? formatDuration(r.combos / Bench.rate) : "–";
    $("st-gpu").textContent = pw ? formatDuration(r.combos / Data.rules.guessesPerSecond) : "–";
    $("st-note").textContent = pw
      ? `Worst case, trying every combination. This browser manages about ${fmtNum(Bench.rate)} guesses/s; the GPU rig figure assumes ${fmtNum(Data.rules.guessesPerSecond)}/s.`
      : "";
    $("st-len").textContent = pw ? pw.length : "–";
  },
};

/* Brute force, two modes:
   demo  - cracks the whole password one slot at a time, at a visible speed
   real  - guesses the first 6 characters together, as fast as the browser can */
const Brute = {
  raf: 0, RATE: 70 /* demo guesses per second per slot */, PAUSE: 350 /* ms */, REAL_CHARS: 6,
  stop() { cancelAnimationFrame(this.raf); this.raf = 0; },

  charset(text) {
    const c = Pwd.classes(text);
    return (c[2].ok ? "0123456789" : "") + (c[0].ok ? "abcdefghijklmnopqrstuvwxyz" : "") +
           (c[1].ok ? "ABCDEFGHIJKLMNOPQRSTUVWXYZ" : "") + (c[3].ok ? "!@#$%^&*()-_=+[]{};:'\",.<>/?`~\\|" : "");
  },

  // builds n slots and resets the readouts; returns the slot elements
  setup(n, set, rate) {
    const box = $("bf-slots");
    box.innerHTML = Array(n).fill('<div class="slot"><span class="ch">?</span><small>0</small></div>').join("");
    $("bf-set").textContent = `${set.length} symbols`;
    $("bf-demo").textContent = "0"; $("bf-rate").textContent = rate; $("bf-eta").textContent = "–";
    $("bf-bar").style.width = "0%";
    return [...box.children];
  },
  paint(guesses, fraction) {
    $("bf-demo").textContent = fmtNum(guesses);
    $("bf-bar").style.width = fraction * 100 + "%";
  },

  /* ---- demo: slot by slot ---- */
  startDemo() {
    this.stop();
    const pw = $("pw-input").value, out = $("bf-result");
    if (!pw) return say(out, "Type a password first.", "err");

    const set = this.charset(pw), n = pw.length, goal = [...pw].map((c) => set.indexOf(c));
    const slots = this.setup(n, set, `${this.RATE}/s per slot`);
    say(out, `Demo: cracking ${n} characters, one slot at a time…`);

    let slot = 0, done = 0, phase = "spin", mark = performance.now();
    const t0 = mark;
    slots[0].classList.add("active");

    const frame = (now) => {
      const g = goal[slot], el = slots[slot];
      if (phase === "spin") {
        const tries = Math.min(g + 1, Math.floor(((now - mark) * this.RATE) / 1000) + 1);
        el.querySelector(".ch").textContent = set[tries - 1];
        el.querySelector("small").textContent = tries;
        this.paint(done + tries, (slot + tries / (g + 1)) / n);
        if (tries > g) { el.classList.replace("active", "locked"); done += tries; phase = "pause"; mark = now; }
      } else if (now - mark > this.PAUSE) {
        slot++;
        if (slot === n) {
          this.paint(done, 1);
          return say(out, `Demo: cracked "${pw}" in ${((now - t0) / 1000).toFixed(1)}s using ${fmtNum(done)} guesses.`, "err");
        }
        slots[slot].classList.add("active"); phase = "spin"; mark = now;
      }
      this.raf = requestAnimationFrame(frame);
    };
    this.raf = requestAnimationFrame(frame);
  },

  /* ---- real: all characters guessed together ---- */
  startReal() {
    this.stop();
    const pw = $("pw-input").value, out = $("bf-result");
    if (!pw) return say(out, "Type a password first.", "err");

    const n = Math.min(this.REAL_CHARS, pw.length), target = pw.slice(0, n);
    const set = this.charset(target), base = set.length, goal = [...target].map((c) => set.indexOf(c));
    const total = Math.pow(base, n), last = n - 1, digits = new Int32Array(n);
    const slots = this.setup(n, set, "–");
    slots.forEach((s) => s.classList.add("active"));
    say(out, `Real attack: guessing the first ${n} characters together from ${base} symbols. Press Stop any time.`);

    let count = 0, found = false;
    const startAt = performance.now();
    const prefixMatches = () => { for (let j = 0; j < last; j++) if (digits[j] !== goal[j]) return false; return true; };

    const frame = () => {
      const t0 = performance.now();
      while (!found && performance.now() - t0 < 16) {
        for (let batch = 0; batch < 20000 && !found; batch++) {
          const ok = prefixMatches();
          for (let d = 0; d < base; d++) {
            count++;
            if (ok && d === goal[last]) { digits[last] = d; found = true; break; }
          }
          if (found) break;
          let j = last - 1;                      // odometer carry on the leading digits
          for (; j >= 0; j--) { if (++digits[j] < base) break; digits[j] = 0; }
          if (j < 0) break;
        }
      }
      if (!found) digits[last] = (count - 1) % base;
      const elapsed = (performance.now() - startAt) / 1000, rate = count / Math.max(elapsed, 0.001);
      slots.forEach((s, i) => { s.querySelector(".ch").textContent = set[digits[i]]; });
      this.paint(count, count / total);
      $("bf-rate").textContent = fmtNum(rate) + "/s";
      $("bf-eta").textContent = found ? "0" : formatDuration((total - count) / rate);

      if (found) {
        slots.forEach((s) => s.classList.replace("active", "locked"));
        this.paint(count, 1);
        Bench.rate = rate; PwdUI.update();
        const rest = pw.length - n;
        return say(out, `Real attack: cracked "${target}" in ${elapsed.toFixed(2)}s after ${fmtNum(count)} guesses.` +
          (rest ? ` The other ${rest} character${rest > 1 ? "s were" : " was"} not attacked.` : " That was the whole password."), "err");
      }
      this.raf = requestAnimationFrame(frame);
    };
    this.raf = requestAnimationFrame(frame);
  },
};

/* Background effect: falling code */
const Rain = {
  init() {
    const c = $("matrix"), x = c.getContext("2d"), size = 16;
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const chars = "01ABCDEF<>/{}アイウエオカキクケコ";
    let drops = [];
    const resize = () => { c.width = innerWidth; c.height = innerHeight; drops = Array.from({ length: Math.floor(c.width / size) }, () => Math.random() * c.height / size); };
    resize(); addEventListener("resize", resize);
    setInterval(() => {
      x.fillStyle = "rgba(4,10,14,.12)"; x.fillRect(0, 0, c.width, c.height); x.font = size + "px monospace";
      drops.forEach((y, i) => {
        x.fillStyle = Math.random() > 0.95 ? "#00b8ff" : "#00ff9c";
        x.fillText(chars[Math.floor(Math.random() * chars.length)], i * size, y * size);
        drops[i] = y * size > c.height && Math.random() > 0.975 ? 0 : y + 1;
      });
    }, 60);
  },
};

/* ---------- 6. Boot ---------- */
function bindEvents() {
  document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => Auth.setMode(t.dataset.auth)));
  $("auth-submit").addEventListener("click", () => Auth.submit());
  [$("auth-user"), $("auth-pass")].forEach((i) => i.addEventListener("keydown", (e) => e.key === "Enter" && Auth.submit()));
  $("btn-logout").addEventListener("click", () => Auth.logout());
  $("btn-exit").addEventListener("click", () => { Auth.logout(); show("exit"); });

  $("enc-apply").addEventListener("click", () => Crypt.apply());
  $("dec-step").addEventListener("click", () => Crypt.stepBack());
  $("enc-reset").addEventListener("click", () => Crypt.reset());

  $("totp-check").addEventListener("input", (e) => Totp.verify(e.target.value.replace(/\D/g, "")));

  $("pw-input").addEventListener("input", () => PwdUI.update());
  $("pw-toggle").addEventListener("click", (e) => {
    const f = $("pw-input"); f.type = f.type === "password" ? "text" : "password";
    e.target.textContent = f.type === "password" ? "Show" : "Hide";
  });
  $("bf-start").addEventListener("click", () => Brute.startDemo());
  $("bf-real").addEventListener("click", () => Brute.startReal());
  $("bf-stop").addEventListener("click", () => Brute.stop());
}

const KEY_HINTS = { caesar: "Shift 1–25 (blank = random)", vigenere: "Keyword, letters only (blank = random)", atbash: "No key needed",
  railfence: "Rails 2–10 (blank = random)", columnar: "Keyword, letters only (blank = random)" };
function syncKeyField() {
  const m = $("enc-method").value, classical = m in KEY_HINTS;
  $("key-field").style.display = classical ? "" : "none";
  $("enc-key").disabled = m === "atbash"; $("enc-key").value = "";
  $("enc-key").placeholder = KEY_HINTS[m] || "";
}
$("enc-method").addEventListener("change", syncKeyField);
syncKeyField(); Rain.init();
bindEvents();
loadData().then(() => { Bench.run(); PwdUI.update(); });