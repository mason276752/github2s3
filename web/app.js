// github2s3 admin panel: a static page talking to the Worker's /__admin API.
// No build step and no dependencies; every value from the server is put in
// the page as text (never as HTML).

import { t, lang, setLang, LANGS, has } from "./i18n.js";

const LS_ENDPOINT = "github2s3.endpoint";
const LS_SESSION = "github2s3.session";
const DEFAULTS = window.GITHUB2S3_CONFIG || {};

const state = {
  endpoint: "",
  session: null, // {token, expires, username, endpoint}
  status: null, // {setup_required, setup_token_required}
  config: null, // the server's configuration view
  tab: "accounts",
  resetting: false,
};

// ------------------------------------------------------------------ DOM helpers

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const app = () => document.getElementById("app");

function mount(...nodes) {
  app().replaceChildren(...nodes);
  renderTopbar();
}

let toastTimer;
function toast(msg, kind = "ok") {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = `toast show ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.className = "toast"), kind === "error" ? 7000 : 3500);
}

function field(label, input, help) {
  const id = input.id || `f${Math.random().toString(36).slice(2, 9)}`;
  input.id = id;
  return h("div", { class: "field" }, h("label", { for: id }, label), input, help && h("p", { class: "help" }, help));
}

function copyButton(getText) {
  return h(
    "button",
    {
      type: "button",
      class: "btn small ghost",
      onclick: async (e) => {
        try {
          await navigator.clipboard.writeText(getText());
          e.target.textContent = t("copied");
          setTimeout(() => (e.target.textContent = t("copy")), 1500);
        } catch {
          toast("clipboard unavailable", "error");
        }
      },
    },
    t("copy"),
  );
}

/// Disable a form's controls while `fn` runs.
async function busy(form, fn) {
  const controls = [...form.querySelectorAll("button, input, textarea, select")];
  const was = controls.map((c) => c.disabled);
  controls.forEach((c) => (c.disabled = true));
  form.classList.add("busy");
  try {
    return await fn();
  } finally {
    controls.forEach((c, i) => (c.disabled = was[i]));
    form.classList.remove("busy");
  }
}

// ------------------------------------------------------------------ API

class ApiError extends Error {
  constructor(message, status, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function api(method, path, body) {
  const headers = {};
  if (state.session?.token) headers.authorization = `Bearer ${state.session.token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  let res;
  try {
    res = await fetch(`${state.endpoint}/__admin/${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      credentials: "omit",
    });
  } catch {
    throw new ApiError(t("err.network", { endpoint: state.endpoint }), 0, "Network");
  }
  if (res.status === 204) return null;
  let data = null;
  if ((res.headers.get("content-type") || "").includes("application/json")) {
    data = await res.json().catch(() => null);
  }
  if (!data) throw new ApiError(t("err.notAdmin"), res.status, "NotAdmin");
  if (!res.ok) {
    if (res.status === 401 && state.session && path !== "login") {
      clearSession();
      setTimeout(renderLogin, 0);
    }
    throw new ApiError(data.error || `${res.status}`, res.status, data.code);
  }
  return data;
}

function saveSession(r) {
  state.session = { token: r.token, expires: r.expires, username: r.username, endpoint: state.endpoint };
  localStorage.setItem(LS_SESSION, JSON.stringify(state.session));
}

function loadSession() {
  try {
    const s = JSON.parse(localStorage.getItem(LS_SESSION) || "null");
    if (s && s.endpoint === state.endpoint && s.expires > Date.now()) return s;
  } catch {}
  return null;
}

function clearSession() {
  state.session = null;
  state.config = null;
  localStorage.removeItem(LS_SESSION);
}

function normalizeEndpoint(v) {
  v = (v || "").trim().replace(/\/+$/, "");
  if (!v) return "";
  if (!/^https?:\/\//i.test(v)) v = `https://${v}`;
  try {
    const u = new URL(v);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
    if (u.protocol !== "https:" && !local) return null;
    return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
  } catch {
    return null;
  }
}

// ------------------------------------------------------------------ top bar

function renderTopbar() {
  const bar = document.getElementById("topbar-right");
  const langSelect = h(
    "select",
    {
      class: "lang",
      "aria-label": "Language",
      onchange: (e) => {
        setLang(e.target.value);
        document.title = t("app.title");
        rerender();
      },
    },
    LANGS.map((l) => {
      const o = h("option", { value: l }, l === "zh-TW" ? "繁體中文" : "English");
      o.selected = l === lang;
      return o;
    }),
  );
  const items = [
    state.endpoint &&
      h(
        "button",
        { class: "endpoint", title: t("endpoint.change"), onclick: () => renderConnect() },
        state.endpoint.replace(/^https?:\/\//, ""),
      ),
    langSelect,
    state.session && state.config && h("button", { class: "btn small ghost", onclick: logout }, t("logout")),
  ];
  bar.replaceChildren(...items.filter(Boolean));
  document.querySelector(".brand-title").textContent = t("app.title");
}

let rerender = () => {};

// ------------------------------------------------------------------ connect / setup / login

function card(title, ...body) {
  return h("section", { class: "card narrow" }, h("h1", {}, title), ...body);
}

function renderLoading() {
  rerender = renderLoading;
  mount(h("p", { class: "muted center" }, t("loading")));
}

function renderConnect(error) {
  rerender = () => renderConnect(error);
  const input = h("input", {
    type: "url",
    required: true,
    placeholder: "https://s3.example.com",
    value: state.endpoint || DEFAULTS.endpoint || "",
    autocomplete: "url",
  });
  const form = h(
    "form",
    {
      onsubmit: async (e) => {
        e.preventDefault();
        const ep = normalizeEndpoint(input.value);
        if (!ep) return toast(t("err.endpoint"), "error");
        state.endpoint = ep;
        localStorage.setItem(LS_ENDPOINT, ep);
        state.session = loadSession();
        await connect();
      },
    },
    field(t("endpoint"), input, t("endpoint.help")),
    error && h("p", { class: "alert error" }, error),
    h("div", { class: "row end" }, h("button", { class: "btn primary" }, t("connect"))),
  );
  mount(card(t("connect.title"), form));
  input.focus();
}

async function connect() {
  renderLoading();
  try {
    state.status = await api("GET", "status");
  } catch (e) {
    return renderConnect(e.message);
  }
  state.resetting = false;
  if (state.status.setup_required) return renderSetup();
  if (state.session) {
    try {
      await loadConfig();
      return renderDashboard();
    } catch (e) {
      if (e.status !== 401) toast(e.message, "error");
    }
  }
  renderLogin();
}

function passwordPair() {
  const pass = h("input", { type: "password", required: true, minlength: 8, autocomplete: "new-password" });
  const confirm = h("input", { type: "password", required: true, minlength: 8, autocomplete: "new-password" });
  const check = () => confirm.setCustomValidity(confirm.value === pass.value ? "" : t("password.mismatch"));
  pass.addEventListener("input", check);
  confirm.addEventListener("input", check);
  return { pass, confirm };
}

function renderSetup() {
  rerender = renderSetup;
  const user = h("input", { required: true, maxlength: 64, autocomplete: "username", value: "admin" });
  const { pass, confirm } = passwordPair();
  const needToken = state.status.setup_token_required;
  const token = h("input", { type: "password", required: true, autocomplete: "off" });
  const form = h(
    "form",
    {
      onsubmit: (e) => {
        e.preventDefault();
        busy(form, async () => {
          try {
            const body = { username: user.value, password: pass.value };
            if (needToken) body.setup_token = token.value;
            saveSession(await api("POST", "setup", body));
            await loadConfig();
            renderDashboard();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    },
    h("p", {}, t("setup.intro")),
    needToken && field(t("setup.token"), token, t("setup.token.help")),
    field(t("username"), user),
    field(t("password"), pass, t("password.rule")),
    field(t("password.confirm"), confirm),
    h(
      "div",
      { class: "row end" },
      state.resetting && h("button", { type: "button", class: "btn ghost", onclick: renderLogin }, t("cancel")),
      h("button", { class: "btn primary" }, t("setup.submit")),
    ),
  );
  mount(card(t("setup.title"), form));
  (needToken ? token : user).focus();
}

function renderLogin() {
  rerender = renderLogin;
  state.resetting = false;
  const user = h("input", { required: true, autocomplete: "username" });
  const pass = h("input", { type: "password", required: true, autocomplete: "current-password" });
  const form = h(
    "form",
    {
      onsubmit: (e) => {
        e.preventDefault();
        busy(form, async () => {
          try {
            saveSession(await api("POST", "login", { username: user.value, password: pass.value }));
            await loadConfig();
            renderDashboard();
          } catch (err) {
            pass.select();
            toast(err.message, "error");
          }
        });
      },
    },
    field(t("username"), user),
    field(t("password"), pass),
    h("div", { class: "row end" }, h("button", { class: "btn primary" }, t("login.submit"))),
    state.status?.setup_token_required &&
      h(
        "p",
        { class: "center" },
        h(
          "button",
          {
            type: "button",
            class: "link",
            onclick: () => {
              state.resetting = true;
              renderSetup();
            },
          },
          t("setup.reset"),
        ),
      ),
  );
  mount(card(t("login.title"), form));
  user.focus();
}

async function logout() {
  try {
    await api("POST", "logout");
  } catch {}
  clearSession();
  renderLogin();
}

// ------------------------------------------------------------------ configuration

async function loadConfig() {
  state.config = await api("GET", "config");
}

/// The full update the API expects, from the current view: secrets
/// unchanged (absent = keep), everything else as it is.
function baseUpdate(cfg) {
  return {
    version: cfg.version,
    // Bucket names only: their deploy keys are kept.
    accounts: Object.fromEntries(
      Object.entries(cfg.accounts).map(([n, a]) => [n, { buckets: a.buckets.map((b) => ({ name: b.name })) }]),
    ),
    public_buckets: structuredClone(cfg.public_buckets),
    settings: { ...cfg.settings },
  };
}

async function saveConfig(mutate) {
  const update = baseUpdate(state.config);
  mutate(update);
  try {
    const saved = await api("PUT", "config", update);
    const { generated, ...view } = saved;
    state.config = view;
    toast(t("saved", { v: state.config.version }));
    return saved;
  } catch (e) {
    if (e.status === 409 && e.code === "VersionConflict") {
      await loadConfig().catch(() => {});
      renderDashboard();
    }
    toast(e.message, "error");
    return false;
  }
}

// ------------------------------------------------------------------ dashboard

const TABS = ["accounts", "public", "settings", "security"];

function renderDashboard() {
  rerender = renderDashboard;
  const cfg = state.config;
  const tabs = h(
    "nav",
    { class: "tabs", role: "tablist" },
    TABS.map((id) =>
      h(
        "button",
        {
          role: "tab",
          class: `tab${state.tab === id ? " active" : ""}`,
          "aria-selected": String(state.tab === id),
          onclick: () => {
            state.tab = id;
            renderDashboard();
          },
        },
        t(`tab.${id}`),
      ),
    ),
  );
  const body = { accounts: accountsTab, public: publicTab, settings: settingsTab, security: securityTab }[state.tab]();
  mount(
    h(
      "div",
      { class: "dashboard" },
      cfg.error && h("p", { class: "alert error" }, t("config.error", { msg: cfg.error })),
      tabs,
      h("section", { class: "card" }, body),
      h("p", { class: "muted small center" }, t("version", { v: cfg.version })),
    ),
  );
}

// ---------------------------------------------------------------- accounts

function chip(text, kind = "") {
  return h("span", { class: `chip ${kind}` }, text);
}

function credChips(a) {
  const out = [];
  if (a.key) out.push(chip(a.key.error ? `SSH ⚠ ${a.key.error}` : `SSH ${a.key.algorithm || ""}`, a.key.error ? "warn" : "key"));
  if (a.token) out.push(chip(`PAT ${a.token.hint}`, "token"));
  if (a.secret) out.push(chip("Secret", "secret"));
  return out.length ? out : h("span", { class: "muted" }, t("none"));
}

function bucketChips(list) {
  if (!list?.length) return h("span", { class: "muted" }, t("none"));
  return list.map((b) => {
    const c = chip(b.key ? `${b.name} 🔑` : b.name, b.key?.error ? "warn" : "bucket");
    if (b.key) c.title = b.key.error || `${t("bucket.key")}: ${b.key.fingerprint}`;
    return c;
  });
}

function accountsTab() {
  const cfg = state.config;
  const names = Object.keys(cfg.accounts);
  const rows = names.map((name) => {
    const a = cfg.accounts[name];
    return h(
      "tr",
      {},
      h("td", { "data-label": t("accounts.col.id") }, h("code", {}, name)),
      h("td", { "data-label": t("accounts.col.creds") }, credChips(a)),
      h("td", { "data-label": t("accounts.col.buckets") }, bucketChips(a.buckets)),
      h(
        "td",
        { class: "actions" },
        h("button", { class: "btn small ghost", onclick: () => connectInfo(name, a) }, t("accounts.connect")),
        h("button", { class: "btn small", onclick: () => accountDialog(name) }, t("edit")),
        h("button", { class: "btn small danger", onclick: () => deleteAccount(name) }, t("delete")),
      ),
    );
  });
  return [
    h(
      "div",
      { class: "row between" },
      h("p", { class: "muted" }, t("accounts.intro")),
      h("button", { class: "btn primary", onclick: () => accountDialog(null) }, t("accounts.add")),
    ),
    rows.length
      ? h(
          "table",
          { class: "table" },
          h(
            "thead",
            {},
            h("tr", {}, h("th", {}, t("accounts.col.id")), h("th", {}, t("accounts.col.creds")), h("th", {}, t("accounts.col.buckets")), h("th", {})),
          ),
          h("tbody", {}, rows),
        )
      : h("p", { class: "empty" }, t("accounts.empty")),
  ];
}

async function deleteAccount(name) {
  if (!confirm(t("accounts.delete.confirm", { name }))) return;
  if (await saveConfig((u) => delete u.accounts[name])) renderDashboard();
}

function randomSecret(n = 40) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const out = [];
  while (out.length < n) {
    for (const b of crypto.getRandomValues(new Uint8Array(64))) {
      if (b < 248 && out.length < n) out.push(alphabet[b % 62]);
    }
  }
  return out.join("");
}

/// `value()` of a key input that asks the server to generate the key.
const GENERATE = Symbol("generate");

/// An input for a write-only secret. `value()` is undefined (keep), ""
/// (remove), GENERATE (a new key made on the server) or the new value.
/// `addLabel`: start collapsed behind a button while nothing is set;
/// `keygen`: offer to generate the key on the server.
function secretInput({ current, multiline, placeholder, generate, info, addLabel, keygen }) {
  const initial = current ? "keep" : addLabel ? "absent" : "new";
  let mode = initial;
  const input = multiline
    ? h("textarea", { rows: 6, spellcheck: "false", autocomplete: "off", placeholder, class: "mono" })
    : h("input", { type: "password", autocomplete: "new-password", spellcheck: "false", placeholder, class: "mono" });
  const note = h("p", { class: "help" });
  const box = h("div", { class: "secret-field" });
  const btn = (label, onclick, cls = "btn small") => h("button", { type: "button", class: cls, onclick }, label);
  const go = (m, focus) => () => {
    mode = m;
    if (m !== "new" && m !== "replace") input.value = "";
    render();
    if (focus) input.focus();
  };
  const genBtn = () => keygen && btn(current ? t("key.regenerate") : t("key.generate"), go("generate"));
  const render = () => {
    const parts = [];
    if (mode === "absent") {
      parts.push(h("div", { class: "row" }, btn(addLabel, go("new", true), "btn small ghost"), genBtn()));
    } else if (mode === "keep") {
      parts.push(
        h(
          "div",
          { class: "row" },
          chip(t("account.set"), "ok"),
          current.generated && chip(t("key.generated"), "key"),
          btn(t("replace"), go("replace", true)),
          genBtn(),
          btn(t("remove"), go("remove"), "btn small danger"),
        ),
        info && info(current),
      );
    } else if (mode === "remove") {
      parts.push(h("div", { class: "row" }, chip(t("account.willRemove"), "warn"), btn(t("undo"), go(initial))));
    } else if (mode === "generate") {
      parts.push(h("div", { class: "row" }, chip(t("key.willGenerate"), "key"), btn(t("undo"), go(initial))));
    } else {
      const tools = [];
      if (!multiline) {
        tools.push(btn("👁", () => (input.type = input.type === "password" ? "text" : "password"), "btn small ghost"));
      }
      if (generate) {
        tools.push(
          btn(t("generate"), () => {
            input.value = randomSecret();
            input.type = "text";
            note.textContent = t("account.secret.generated");
          }),
          copyButton(() => input.value),
        );
      }
      if (mode === "replace") tools.push(btn(t("undo"), go("keep"), "btn small ghost"));
      else if (addLabel) tools.push(btn(t("cancel"), go("absent"), "btn small ghost"));
      parts.push(h("div", { class: "row grow" }, input, tools), note);
    }
    box.replaceChildren(...parts.filter(Boolean));
  };
  render();
  const typed = () => !!input.value.trim();
  return {
    el: box,
    input,
    value: () => {
      if (mode === "keep" || mode === "absent") return undefined;
      if (mode === "remove") return "";
      if (mode === "generate") return GENERATE;
      return typed() ? input.value : undefined;
    },
    willHave: () => (mode === "keep" || mode === "generate" ? true : mode === "remove" || mode === "absent" ? false : typed()),
    /// Whether the user holds this key (so S3 clients can sign with it):
    /// keys generated on the server never leave it.
    held: () => (mode === "keep" ? !current.generated : mode === "new" || mode === "replace" ? typed() : false),
  };
}

const ghDeployKeyUrl = (owner, repo) =>
  `https://github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/settings/keys/new`;
const GH_USER_KEY_URL = "https://github.com/settings/ssh/new";

function ghLink(href, label) {
  return h("a", { class: "btn small", href, target: "_blank", rel: "noopener noreferrer" }, `${label} ↗`);
}

/// A stored key: fingerprint, and its public key to copy to GitHub.
function keyInfo(k, link) {
  if (k.error) return h("p", { class: "alert error" }, k.error);
  return h(
    "div",
    { class: "keyinfo" },
    h("p", { class: "help" }, `${k.algorithm} · ${k.fingerprint}`),
    k.public_key &&
      h(
        "div",
        {},
        h("p", { class: "help" }, t("account.key.public")),
        h("div", { class: "row grow" }, h("code", { class: "pubkey" }, k.public_key), copyButton(() => k.public_key), link),
      ),
  );
}

/// After a save that generated keys: their public halves, to add on GitHub.
function showGenerated(list) {
  const dlg = openDialog(
    h(
      "div",
      {},
      h("h2", {}, t("generated.title")),
      h("p", { class: "help" }, t("generated.intro")),
      list.map((g) =>
        h(
          "div",
          { class: "bucket-row" },
          h("strong", {}, g.bucket ? `${g.account}/${g.bucket}` : t("generated.account", { account: g.account })),
          keyInfo(
            g,
            g.bucket
              ? ghLink(ghDeployKeyUrl(g.account, g.bucket), t("key.github.deploy"))
              : ghLink(GH_USER_KEY_URL, t("key.github.user")),
          ),
        ),
      ),
      h("div", { class: "row end" }, h("button", { class: "btn primary", onclick: () => dlg.close() }, t("close"))),
    ),
  );
}

/// The bucket list of the account dialog: a repository name per row, each
/// with an optional deploy key (a GitHub deploy key reaches one repository).
function bucketEditor(current, owner) {
  const list = h("div", { class: "bucket-list" });
  const rows = [];
  const add = (b) => {
    const name = h("input", {
      value: b?.name || "",
      placeholder: t("bucket.name"),
      pattern: "[A-Za-z0-9._\\-]+",
      maxlength: 100,
      spellcheck: "false",
      class: "mono",
      // A stored deploy key stays with its repository name.
      readonly: b?.key ? true : null,
      title: b?.key ? t("bucket.rename") : null,
    });
    const key = secretInput({
      current: b?.key,
      multiline: true,
      placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----",
      info: (k) => keyInfo(k, owner && ghLink(ghDeployKeyUrl(owner, b.name), t("key.github.deploy"))),
      addLabel: `+ ${t("bucket.addKey")}`,
      keygen: true,
    });
    const row = { name, key, el: null };
    row.el = h(
      "div",
      { class: "bucket-row" },
      h(
        "div",
        { class: "row grow" },
        name,
        h(
          "button",
          {
            type: "button",
            class: "btn small danger",
            onclick: () => {
              rows.splice(rows.indexOf(row), 1);
              row.el.remove();
            },
          },
          t("remove"),
        ),
      ),
      key.el,
    );
    rows.push(row);
    list.append(row.el);
    return row;
  };
  (current || []).forEach(add);
  const el = h(
    "div",
    {},
    list,
    h("button", { type: "button", class: "btn small", onclick: () => add().name.focus() }, `+ ${t("bucket.add")}`),
  );
  return {
    el,
    focus: () => (rows[0] || add()).name.focus(),
    /// [{name, key?}] for the update; `key` absent keeps a stored one.
    value: () =>
      rows
        .map((r) => {
          const entry = { name: r.name.value.trim() };
          const v = r.key.value();
          if (v === GENERATE) entry.generate = true;
          else if (v !== undefined) entry.key = v;
          return entry;
        })
        .filter((b) => b.name),
    rows: () => rows.filter((r) => r.name.value.trim()),
  };
}

function accountDialog(name) {
  const cfg = state.config;
  const a = name ? cfg.accounts[name] : null;
  const id = h("input", {
    required: true,
    maxlength: 39,
    pattern: "[A-Za-z0-9._\\-]+",
    value: name || "",
    autocomplete: "off",
    spellcheck: "false",
  });
  const key = secretInput({
    current: a?.key,
    multiline: true,
    placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----",
    info: (k) => keyInfo(k, ghLink(GH_USER_KEY_URL, t("key.github.user"))),
    addLabel: `+ ${t("account.key.add")}`,
    keygen: true,
  });
  const token = secretInput({ current: a?.token, placeholder: "github_pat_…", info: (c) => h("p", { class: "help mono" }, c.hint) });
  const secret = secretInput({ current: a?.secret, placeholder: t("account.paste"), generate: true });
  const buckets = bucketEditor(a?.buckets, name);
  const err = h("p", { class: "alert error", hidden: true });

  const form = h(
    "form",
    {
      method: "dialog",
      onsubmit: (e) => {
        e.preventDefault();
        // The same rules as the server: something to sign with, and a way
        // into GitHub for every listed repository.
        const rows = buckets.rows();
        // Keys generated on the server never leave it: clients cannot sign with them.
        const canSign = secret.willHave() || key.held() || rows.some((r) => r.key.held());
        const reach =
          key.willHave() || token.willHave() || (rows.length > 0 && rows.every((r) => r.key.willHave()));
        if (!canSign || !reach) {
          err.textContent = t("account.need");
          err.hidden = false;
          return;
        }
        const newName = id.value.trim();
        const entry = { buckets: buckets.value() };
        for (const [k, inp] of [["key", key], ["token", token], ["secret", secret]]) {
          const v = inp.value();
          if (v === GENERATE) entry.generate_key = true;
          else if (v !== undefined) entry[k] = v;
        }
        if (name && newName !== name) entry.from = name;
        busy(form, async () => {
          const saved = await saveConfig((u) => {
            if (name) delete u.accounts[name];
            u.accounts[newName] = entry;
          });
          if (saved) {
            dlg.close();
            renderDashboard();
            if (saved.generated?.length) showGenerated(saved.generated);
          }
        });
      },
    },
    h("h2", {}, name ? t("account.edit", { name }) : t("account.new")),
    field(t("account.id"), id, t("account.id.help")),
    h("div", { class: "field" }, h("label", {}, t("account.buckets")), buckets.el, h("p", { class: "help" }, t("account.buckets.help"))),
    h("div", { class: "field" }, h("label", {}, t("account.token")), token.el, h("p", { class: "help" }, t("account.token.help"))),
    h("div", { class: "field" }, h("label", {}, t("account.secret")), secret.el, h("p", { class: "help" }, t("account.secret.help"))),
    h("div", { class: "field" }, h("label", {}, t("account.key")), key.el, h("p", { class: "help" }, t("account.key.help"))),
    h("p", { class: "help" }, t("account.need")),
    err,
    h(
      "div",
      { class: "row end" },
      h("button", { type: "button", class: "btn ghost", onclick: () => dlg.close() }, t("cancel")),
      h("button", { class: "btn primary" }, t("save")),
    ),
  );
  const dlg = openDialog(form);
  name ? buckets.focus() : id.focus();
}

function openDialog(content) {
  const dlg = h("dialog", { class: "dialog" }, content);
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  return dlg;
}

function connectInfo(name, a) {
  const region = "auto";
  const bucket = a.buckets?.[0]?.name || "<repo>";
  // What clients sign with: the account secret, else the account key, else
  // the bucket's own deploy key.
  const how = a.secret ? "secret" : a.key && !a.key.generated ? "key" : "deploy";
  const lines = [
    `export AWS_ACCESS_KEY_ID=${name}`,
    how === "secret"
      ? `export AWS_SECRET_ACCESS_KEY='<secret access key>'`
      : `export AWS_SECRET_ACCESS_KEY="$(sed '1d;$d' ~/.ssh/<private key> | tr -d '\\n')"`,
    `export AWS_DEFAULT_REGION=${region}`,
    `aws --endpoint-url ${state.endpoint} s3 ls s3://${bucket}/`,
  ];
  const snippet = lines.join("\n");
  const kv = (k, v) => h("tr", {}, h("th", {}, k), h("td", {}, v));
  const dlg = openDialog(
    h(
      "div",
      {},
      h("h2", {}, t("connect.title2")),
      h(
        "table",
        { class: "kv" },
        kv("Endpoint", h("code", {}, state.endpoint)),
        kv("Access Key ID", h("code", {}, name)),
        kv("Secret Access Key", t(`connect.secret.${how}`)),
        kv("Region", t("connect.region")),
      ),
      h("pre", { class: "snippet" }, snippet),
      h("div", { class: "row end" }, copyButton(() => snippet), h("button", { class: "btn", onclick: () => dlg.close() }, t("close"))),
    ),
  );
}

// ---------------------------------------------------------------- public buckets

function publicTab() {
  const cfg = state.config;
  const rows = Object.entries(cfg.public_buckets).map(([name, p]) => ({ name, repo: p.repo, ref: p.ref || "", list: !!p.list }));
  const tbody = h("tbody");
  const addRow = (r = { name: "", repo: "", ref: "", list: false }) => {
    const tr = h(
      "tr",
      { class: "edit-row" },
      h("td", { "data-label": t("public.col.name") }, h("input", { name: "name", value: r.name, required: true, pattern: "[A-Za-z0-9._\\-]+", spellcheck: "false" })),
      h("td", { "data-label": t("public.col.repo") }, h("input", { name: "repo", value: r.repo, required: true, pattern: "[A-Za-z0-9._\\-]+/[A-Za-z0-9._\\-]+", placeholder: "owner/repo", spellcheck: "false" })),
      h("td", { "data-label": t("public.col.ref") }, h("input", { name: "ref", value: r.ref, placeholder: "main", spellcheck: "false" })),
      h("td", { "data-label": t("public.col.list"), class: "center" }, h("input", { type: "checkbox", name: "list", checked: r.list })),
      h("td", { class: "actions" }, h("button", { type: "button", class: "btn small danger", onclick: () => tr.remove() }, t("remove"))),
    );
    tbody.append(tr);
  };
  rows.forEach(addRow);
  const form = h(
    "form",
    {
      onsubmit: (e) => {
        e.preventDefault();
        const pb = {};
        for (const tr of tbody.querySelectorAll("tr")) {
          const v = (n) => tr.querySelector(`[name=${n}]`);
          const name = v("name").value.trim().toLowerCase();
          if (!name) continue;
          const entry = { repo: v("repo").value.trim(), list: v("list").checked };
          if (v("ref").value.trim()) entry.ref = v("ref").value.trim();
          pb[name] = entry;
        }
        busy(form, async () => {
          if (await saveConfig((u) => (u.public_buckets = pb))) renderDashboard();
        });
      },
    },
    h("p", { class: "muted" }, t("public.intro")),
    h(
      "table",
      { class: "table" },
      h(
        "thead",
        {},
        h("tr", {}, h("th", {}, t("public.col.name")), h("th", {}, t("public.col.repo")), h("th", {}, t("public.col.ref")), h("th", {}, t("public.col.list")), h("th", {})),
      ),
      tbody,
    ),
    h(
      "div",
      { class: "row between foot" },
      h("button", { type: "button", class: "btn", onclick: () => addRow() }, `+ ${t("add")}`),
      h("button", { class: "btn primary" }, t("save")),
    ),
  );
  return form;
}

// ---------------------------------------------------------------- settings

const SETTINGS = {
  access: [
    ["RESTRICT_BUCKETS", { type: "bool", def: "off" }],
    ["CORS_ALLOW_ORIGIN", { def: "*" }],
    ["S3_VHOST_DOMAIN", { def: "—" }],
    ["DEFAULT_BRANCH_REGIONS", { def: "auto,us-east-1" }],
  ],
  limits: [
    ["MAX_OBJECT_SIZE", { def: "52428800", num: true }],
    ["MAX_FETCH_BYTES", { def: "max(2 × MAX_OBJECT_SIZE, 96 MiB)", num: true }],
    ["HEAD_CACHE_MS", { def: "0", num: true }],
    ["TREE_CACHE_MB", { def: "32", num: true }],
    ["BLOB_CACHE_MB", { def: "16", num: true }],
    ["RAW_HEAD_MAX", { def: "20", num: true }],
  ],
  git: [
    ["GIT_TRANSPORT", { type: "select", options: ["auto", "ssh", "https"], def: "auto" }],
    ["PACK_COMPRESSION", { type: "select", options: ["none", "auto"], def: "none" }],
    ["API_BLOB_MIN_BYTES", { def: "1048576" }],
    ["COMMIT_NAME", { def: "github2s3" }],
    ["COMMIT_EMAIL", { def: "github2s3@users.noreply.github.com" }],
    ["GIT_HTTP_BASE", { def: "https://github.com" }],
    ["RAW_BASE_URL", { def: "https://raw.githubusercontent.com" }],
    ["GITHUB_API_BASE", { def: "https://api.github.com" }],
    ["HTTP_REPO_TEMPLATE", { def: "{owner}/{repo}" }],
    ["REPO_PATH_TEMPLATE", { def: "{owner}/{repo}.git" }],
  ],
  ssh: [
    ["SSH_HOST", { def: "github.com" }],
    ["SSH_PORT", { def: "22", num: true }],
    ["SSH_USER", { def: "git" }],
    ["SSH_HOST_FINGERPRINTS", { def: "GitHub" }],
    ["SSH_POOL_SIZE", { def: "4", num: true }],
    ["SSH_IDLE_SECS", { def: "50", num: true }],
    ["SSH_KEEPALIVE_SECS", { def: "0", num: true }],
  ],
  debug: [
    ["DO_LOCATION_HINT", { def: "enam" }],
    ["DEBUG_HEADERS", { type: "bool", def: "off" }],
    ["BENCH_ENDPOINT", { type: "bool", def: "off" }],
  ],
};

function settingInput(key, meta, current, envValue) {
  const inherit = envValue != null ? t("settings.env", { v: envValue }) : t("settings.default", { v: meta.def ?? "—" });
  if (meta.type === "bool" || meta.type === "select") {
    const options = meta.type === "bool" ? [["1", t("settings.on")], ["0", t("settings.off")]] : meta.options.map((o) => [o, o]);
    const sel = h(
      "select",
      { name: key },
      h("option", { value: "" }, `${t("settings.inherit")} (${inherit})`),
      options.map(([v, label]) => h("option", { value: v }, label)),
    );
    sel.value = current ?? "";
    if (sel.value !== (current ?? "")) {
      sel.append(h("option", { value: current }, current));
      sel.value = current;
    }
    return sel;
  }
  return h("input", {
    name: key,
    value: current ?? "",
    placeholder: inherit,
    inputmode: meta.num ? "numeric" : null,
    spellcheck: "false",
  });
}

function settingsTab() {
  const cfg = state.config;
  const known = new Set(Object.values(SETTINGS).flat().map(([k]) => k));
  const groups = { ...SETTINGS };
  const other = cfg.setting_keys.filter((k) => !known.has(k)).map((k) => [k, {}]);
  if (other.length) groups.debug = [...groups.debug, ...other];
  const allowed = new Set(cfg.setting_keys);
  const form = h(
    "form",
    {
      class: "settings",
      onsubmit: (e) => {
        e.preventDefault();
        const settings = {};
        for (const el of form.querySelectorAll("[name]")) {
          if (el.value.trim()) settings[el.name] = el.value.trim();
        }
        busy(form, async () => {
          if (await saveConfig((u) => (u.settings = settings))) renderDashboard();
        });
      },
    },
    h("p", { class: "muted" }, t("settings.intro")),
    Object.entries(groups).map(([group, items]) =>
      h(
        "fieldset",
        {},
        h("legend", {}, t(`settings.group.${group}`)),
        items
          .filter(([k]) => allowed.has(k))
          .map(([k, meta]) =>
            field(
              k,
              settingInput(k, meta, cfg.settings[k], cfg.env.settings[k]),
              has(`s.${k}`) ? t(`s.${k}`) : null,
            ),
          ),
      ),
    ),
    h("div", { class: "row end sticky" }, h("button", { class: "btn primary" }, t("save"))),
  );
  return form;
}

// ---------------------------------------------------------------- administrator

function securityTab() {
  const current = h("input", { type: "password", required: true, autocomplete: "current-password" });
  const user = h("input", { required: true, maxlength: 64, autocomplete: "username", value: state.config.username });
  const { pass, confirm } = passwordPair();
  const form = h(
    "form",
    {
      class: "narrow-form",
      onsubmit: (e) => {
        e.preventDefault();
        busy(form, async () => {
          try {
            const r = await api("POST", "password", {
              current_password: current.value,
              username: user.value,
              password: pass.value,
            });
            saveSession(r);
            await loadConfig();
            toast(t("security.done"));
            renderDashboard();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      },
    },
    h("h2", {}, t("security.title")),
    h("p", { class: "muted" }, t("security.signedIn", { user: state.config.username })),
    field(t("security.current"), current),
    field(t("security.newUser"), user),
    field(t("security.newPass"), pass, t("password.rule")),
    field(t("password.confirm"), confirm),
    h("div", { class: "row end" }, h("button", { class: "btn primary" }, t("security.submit"))),
  );
  return form;
}

// ------------------------------------------------------------------ start

function boot() {
  setLang(lang);
  document.title = t("app.title");
  const fromUrl = new URLSearchParams(location.search).get("endpoint");
  const ep = normalizeEndpoint(fromUrl || localStorage.getItem(LS_ENDPOINT) || DEFAULTS.endpoint || "");
  if (!ep) return renderConnect();
  state.endpoint = ep;
  state.session = loadSession();
  connect();
}

boot();
