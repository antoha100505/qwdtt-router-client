const state = {
  csrf: "",
  page: "dashboard",
  cache: { profiles: [], servers: [], status: null },
  timers: [],
  listenersBound: false
};

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];

async function api(path, opts = {}) {
  const headers = Object.assign({ "Accept": "application/json" }, opts.headers || {});
  if (opts.body !== undefined && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  if (opts.method && opts.method !== "GET" && state.csrf) {
    headers["X-CSRF-Token"] = state.csrf;
  }
  const res = await fetch(path, Object.assign({ credentials: "same-origin" }, opts, { headers }));
  if (res.status === 204) return null;
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const msg = (data && data.error && data.error.message)
      ? data.error.message
      : (res.status + " " + res.statusText);
    const err = new Error(msg);
    err.status = res.status;
    err.code = data && data.error && data.error.code;
    err.payload = data;
    throw err;
  }
  return data;
}

function fmtBytes(n) {
  n = Number(n || 0);
  const u = ["Б", "КиБ", "МиБ", "ГиБ"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + " " + u[i];
}
function fmtBps(n) { return fmtBytes(n) + "/с"; }

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({
    "&": "\x26amp;",
    "<": "\x26lt;",
    ">": "\x26gt;",
    '"': "\x26quot;",
    "'": "\x26#39;"
  }[c]));
}

function statePill(st) {
  const on = st === "CONNECTED";
  const bad = st === "ERROR";
  return `<span class="pill ${on ? "on" : bad ? "bad" : "off"}">${esc(st || "—")}</span>`;
}

function toast(msg, isError = false) {
  let el = $("#toast");
  if (!el) {
    el = document.createElement("div");
    el.id = "toast";
    el.style.cssText = "position:fixed;right:16px;bottom:16px;padding:10px 14px;border-radius:6px;color:#fff;z-index:2000;font-size:14px;max-width:360px;word-break:break-word;";
    document.body.appendChild(el);
  }
  el.style.background = isError ? "#b00020" : "#1b5e20";
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.hidden = true; }, 4000);
}

function clearTimers() {
  state.timers.forEach(id => clearInterval(id));
  state.timers = [];
}

function closeModal() {
  const root = $("#modal-root");
  if (root) root.innerHTML = "";
}

function openModal(title, formHtml, onSubmit) {
  closeModal();
  let root = $("#modal-root");
  if (!root) {
    root = document.createElement("div");
    root.id = "modal-root";
    document.body.appendChild(root);
  }
  root.innerHTML = `
    <div class="modal-backdrop" style="position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:1500;">
      <div class="modal" style="background:#fff;padding:20px;border-radius:8px;min-width:320px;max-width:92%;max-height:90vh;overflow:auto;box-shadow:0 8px 30px rgba(0,0,0,.25);">
        <h3 style="margin-top:0;">${esc(title)}</h3>
        ${formHtml}
      </div>
    </div>`;
  const form = root.querySelector("form");
  if (form) {
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      try {
        await onSubmit(new FormData(form));
        closeModal();
      } catch (e) {
        toast(e.message, true);
      }
    };
  }
  root.querySelectorAll("[data-close-modal]").forEach(b => {
    b.onclick = closeModal;
  });
}

async function boot() {
  const originEl = $("#origin-label");
  if (originEl) originEl.textContent = location.origin;

  let setup = { required: true };
  try { setup = await api("/api/v1/auth/setup-required"); } catch (e) {}

  let sess = { authenticated: false };
  try { sess = await api("/api/v1/auth/session"); } catch (e) {}

  if (setup.required) { showAuth(true); return; }
  if (!sess.authenticated) { showAuth(false); return; }

  try {
    const csrf = await api("/api/v1/auth/csrf");
    state.csrf = csrf.csrfToken;
  } catch (e) {
    showAuth(false);
    return;
  }
  showApp();
}

function showAuth(isSetup) {
  clearTimers();
  const authEl = $("#auth");
  const appEl = $("#app");
  if (authEl) { authEl.hidden = false; authEl.style.display = ""; }
  if (appEl) { appEl.hidden = true; appEl.style.display = "none"; }

  $("#auth-lead").textContent = isSetup
    ? "Задайте пароль панели (не короче 8 символов). Пароль хранится только на этом роутере."
    : "Введите пароль панели.";
  $("#auth-password2-wrap").hidden = !isSetup;
  $("#auth-submit").textContent = isSetup ? "Создать пароль и войти" : "Войти";

  $("#auth-form").onsubmit = async (ev) => {
    ev.preventDefault();
    $("#auth-error").hidden = true;
    const password = $("#auth-password").value;
    if (isSetup && password !== $("#auth-password2").value) {
      $("#auth-error").hidden = false;
      $("#auth-error").textContent = "Пароли не совпадают.";
      return;
    }
    try {
      const data = await api(isSetup ? "/api/v1/auth/setup" : "/api/v1/auth/login", {
        method: "POST",
        body: { password }
      });
      state.csrf = data.csrfToken;
      showApp();
    } catch (e) {
      $("#auth-error").hidden = false;
      $("#auth-error").textContent = e.message;
    }
  };
}

function showApp() {
  clearTimers();
  const authEl = $("#auth");
  const appEl = $("#app");
  if (authEl) { authEl.hidden = true; authEl.style.display = "none"; }
  if (appEl) { appEl.hidden = false; appEl.style.display = ""; }

  $("#logout").onclick = async () => {
    try { await api("/api/v1/auth/logout", { method: "POST" }); } catch (e) {}
    state.csrf = "";
    clearTimers();
    location.hash = "";
    showAuth(false);
  };

  $("#nav-toggle").onclick = () => $("#side").classList.toggle("open");

  if (!state.listenersBound) {
    state.listenersBound = true;
    window.addEventListener("hashchange", route);
  }

  route();
  refreshTop();
  state.timers.push(setInterval(refreshTop, 5000));
}

async function refreshTop() {
  try {
    const st = await api("/api/v1/status");
    state.cache.status = st;
    const top = $("#top-status");
    if (top) {
      top.innerHTML = statePill(st.state) + " " + esc(st.profileName || st.serverHost || "");
    }
  } catch (e) {
    if (e.status === 401) showAuth(false);
  }
}

function route() {
  const page = (location.hash.replace(/^#\/?/, "").split("?")[0] || "dashboard");
  state.page = page;
  $$("#side a").forEach(a => a.classList.toggle("active", a.dataset.page === page));
  const side = $("#side");
  if (side) side.classList.remove("open");

  const fn = pages[page] || pages.dashboard;
  Promise.resolve(fn()).catch(e => {
    const main = $("#main");
    if (main) main.innerHTML = `<h2>Ошибка</h2><p class="error">${esc(e.message)}</p>`;
  });
}

const pages = {
  async dashboard() {
    $("#main").innerHTML = `<h2>Обзор</h2><p class="muted">Состояние туннеля и счётчики с интерфейса qwdtt0.</p><div id="dash">Загрузка…</div>`;
    const [st, stat] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/statistics")
    ]);
    $("#dash").innerHTML = `
      <div class="grid">
        <div class="card">
          <p class="eyebrow">Состояние</p>
          <h3>${statePill(st.state)}</h3>
          <p>${esc(st.profileName || "Профиль не выбран")}<br>${esc(st.serverHost || "")} · ${esc(st.mode || "")}</p>
          <div class="row">
            <button class="btn primary" data-action="connect">Подключить</button>
            <button class="btn" data-action="disconnect">Отключить</button>
          </div>
          <p class="error" id="dash-err" hidden></p>
        </div>
        <div class="card">
          <p class="eyebrow">Трафик</p>
          <p>Приём: <strong>${fmtBytes(stat.rxBytes)}</strong> · ${fmtBps(stat.rxBps)}</p>
          <p>Отдача: <strong>${fmtBytes(stat.txBytes)}</strong> · ${fmtBps(stat.txBps)}</p>
          <p class="muted">TUN ${esc(stat.tunName || "qwdtt0")} · ${stat.tunUp ? "поднят" : "нет интерфейса"}</p>
        </div>
        <div class="card">
          <p class="eyebrow">Сессия</p>
          <p>Uptime: ${esc(stat.uptimeSeconds || 0)} с</p>
          <p>Переподключений: ${esc(stat.reconnectCount || 0)}</p>
          <p class="muted">${stat.lastError ? "Последняя ошибка: " + esc(stat.lastError) : "Ошибок нет"}</p>
        </div>
      </div>`;
  },

  async profiles() {
    $("#main").innerHTML = `
      <h2>Профили</h2>
      <div class="row">
        <button class="btn primary" data-action="add-profile">Добавить профиль</button>
        <button class="btn" data-action="import-profile">Импорт ссылки</button>
        <button class="btn" data-action="refresh-profiles">Обновить</button>
      </div>
      <div id="profiles-list">Загрузка…</div>`;
    await loadProfiles();
  },

  async servers() {
    $("#main").innerHTML = `
      <h2>Серверы</h2>
      <div class="row">
        <select id="server-profile-filter"><option value="">Все профили</option></select>
        <button class="btn primary" data-action="add-server">Добавить сервер</button>
        <button class="btn" data-action="refresh-servers">Обновить</button>
      </div>
      <div id="servers-list">Загрузка…</div>`;
    await loadServersPage();
  },

  async devices() {
    $("#main").innerHTML = `
      <h2>Устройства</h2>
      <div class="row">
        <button class="btn" data-action="scan-devices">Сканировать</button>
        <button class="btn" data-action="refresh-devices">Обновить</button>
        <button class="btn primary" data-action="add-device">Добавить</button>
      </div>
      <div id="devices-list">Загрузка…</div>`;
    await loadDevices();
  },

  async routing() {
    $("#main").innerHTML = `<h2>Маршрутизация</h2><div id="routing-container">Загрузка…</div>`;
    await loadRouting();
  },

  async dns() {
    $("#main").innerHTML = `<h2>DNS</h2><div id="dns-container">Загрузка…</div>`;
    await loadDns();
  },

  async logs() {
    $("#main").innerHTML = `
      <h2>Журнал</h2>
      <div class="row">
        <select id="log-source">
          <option value="app">Приложение</option>
          <option value="audit">Аудит</option>
          <option value="core">Ядро</option>
        </select>
        <select id="log-level">
          <option value="">Все уровни</option>
          <option value="info">Info</option>
          <option value="warn">Warn</option>
          <option value="error">Error</option>
        </select>
        <button class="btn" data-action="refresh-logs">Обновить</button>
        <a class="btn" href="/api/v1/logs/raw?source=audit" target="_blank">Скачать аудит</a>
      </div>
      <div id="logs-list">Загрузка…</div>`;
    await loadLogs();
  },

  async settings() {
    $("#main").innerHTML = `<h2>Настройки</h2><div id="settings-container">Загрузка…</div>`;
    await loadSettings();
  }
};

async function actConnect() {
  try {
    await api("/api/v1/connect", { method: "POST" });
    toast("Команда подключения отправлена");
    await pages.dashboard();
  } catch (e) {
    toast(e.message, true);
  }
}

async function actDisconnect() {
  try {
    await api("/api/v1/disconnect", { method: "POST" });
    toast("Отключено");
    await pages.dashboard();
  } catch (e) {
    toast(e.message, true);
  }
}

// ---------- Profiles ----------
async function loadProfiles() {
  const box = $("#profiles-list");
  try {
    const data = await api("/api/v1/profiles");
    const list = Array.isArray(data) ? data : (data.items || []);
    state.cache.profiles = list;
    if (!list.length) {
      box.innerHTML = `<p class="muted">Профилей пока нет.</p>`;
      return;
    }
    box.innerHTML = `
      <table class="table">
        <thead><tr><th>ID</th><th>Название</th><th>Активен</th><th>Режим</th><th>Действия</th></tr></thead>
        <tbody>
          ${list.map(p => `
            <tr>
              <td><code>${esc(p.id)}</code></td>
              <td>${esc(p.name || "—")}</td>
              <td>${p.active ? "Да" : "Нет"}</td>
              <td>${esc(p.mode || "—")}</td>
              <td>
                <button class="btn small" data-action="activate-profile" data-id="${esc(p.id)}">Активировать</button>
                <button class="btn small" data-action="edit-profile" data-id="${esc(p.id)}">Изменить</button>
                <button class="btn small danger" data-action="delete-profile" data-id="${esc(p.id)}">Удалить</button>
              </td>
            </tr>`).join("")}
        </tbody>
      </table>`;
  } catch (e) {
    box.innerHTML = `<p class="error">Ошибка: ${esc(e.message)}</p>`;
  }
}

function showProfileModal(profile) {
  const isEdit = !!profile;
  const formHtml = `
    <form>
      <label>Название<input name="name" value="${esc(profile?.name || "")}" required></label>
      <label>Хост<input name="host" value="${esc(profile?.host || "")}" required placeholder="IP или домен сервера"></label>
      <label>DTLS порт<input name="dtlsPort" type="number" value="${esc(profile?.dtlsPort ?? 56000)}"></label>
      <label>WG порт<input name="wgPort" type="number" value="${esc(profile?.wgPort ?? "")}"></label>
      <label>Listen порт<input name="listenPort" type="number" value="${esc(profile?.listenPort ?? 9000)}"></label>
      <label>Пароль<input name="password" type="password" value="" ${isEdit ? "" : "required"} placeholder="${isEdit ? "Оставьте пустым, чтобы не менять" : "Пароль профиля"}"></label>
      <label>Хеши (через запятую)<input name="hashes" value="" ${isEdit ? "" : "required"} placeholder="${isEdit ? "Оставьте пустым, чтобы не менять" : "hash1, hash2"}"></label>
      <label>Workers<input name="workers" type="number" value="${esc(profile?.workers ?? 4)}"></label>
      <label>Режим<select name="mode">
        <option value="inherit" ${profile?.mode === "inherit" ? "selected" : ""}>inherit</option>
        <option value="raw" ${profile?.mode === "raw" ? "selected" : ""}>raw</option>
        <option value="wireguard" ${profile?.mode === "wireguard" ? "selected" : ""}>wireguard</option>
      </select></label>
      <div class="row">
        <button type="submit" class="btn primary">Сохранить</button>
        <button type="button" class="btn" data-close-modal>Отмена</button>
      </div>
    </form>`;

  openModal(isEdit ? "Редактировать профиль" : "Новый профиль", formHtml, async (fd) => {
    const hashesRaw = (fd.get("hashes") || "").trim();
    const hashes = hashesRaw
      ? hashesRaw.split(",").map(s => s.trim()).filter(Boolean)
      : undefined;

    const body = {
      name: fd.get("name"),
      host: fd.get("host"),
      dtlsPort: Number(fd.get("dtlsPort")) || 56000,
      wgPort: Number(fd.get("wgPort")) || undefined,
      listenPort: Number(fd.get("listenPort")) || 9000,
      password: fd.get("password") || undefined,
      hashes: hashes,
      workers: Number(fd.get("workers")) || 4,
      mode: fd.get("mode")
    };

    // Убираем undefined-поля, чтобы не затирать существующие значения при PATCH
    Object.keys(body).forEach(k => {
      if (body[k] === undefined) delete body[k];
    });

    if (isEdit) {
      await api(`/api/v1/profiles/${encodeURIComponent(profile.id)}`, { method: "PATCH", body });
    } else {
      await api("/api/v1/profiles", { method: "POST", body });
    }
    toast("Профиль сохранён");
    await loadProfiles();
  });
}

function showImportProfileModal() {
  const formHtml = `
    <form>
      <label>Ссылка<input name="link" required placeholder="qwdtt://... или subscription URL"></label>
      <div class="row">
        <button type="submit" class="btn primary">Импортировать</button>
        <button type="button" class="btn" data-close-modal>Отмена</button>
      </div>
    </form>`;
  openModal("Импорт ссылки", formHtml, async (fd) => {
    await api("/api/v1/profiles/import", { method: "POST", body: { link: fd.get("link") } });
    toast("Импортировано");
    await loadProfiles();
  });
}

// ---------- Servers ----------
async function loadServersPage() {
  const box = $("#servers-list");
  try {
    const data = await api("/api/v1/profiles");
    const profiles = Array.isArray(data) ? data : (data.items || []);
    state.cache.profiles = profiles;
    const select = $("#server-profile-filter");
    if (select) {
      select.innerHTML = `<option value="">Все профили</option>` +
        profiles.map(p => `<option value="${esc(p.id)}">${esc(p.name || p.id)}</option>`).join("");
      select.onchange = () => loadServers(select.value);
      await loadServers(select.value);
    }
  } catch (e) {
    box.innerHTML = `<p class="error">Ошибка: ${esc(e.message)}</p>`;
  }
}

async function loadServers(profileId = "") {
  const box = $("#servers-list");
  try {
    const qs = profileId ? `?profileId=${encodeURIComponent(profileId)}` : "";
    const data = await api(`/api/v1/servers${qs}`);
    const list = Array.isArray(data) ? data : (data.items || []);
    state.cache.servers = list;
    if (!list.length) {
      box.innerHTML = `<p class="muted">Серверов нет.</p>`;
      return;
    }
    box.innerHTML = `
      <table class="table">
        <thead><tr><th>ID</th><th>Хост</th><th>Порт</th><th>Название</th><th>Профиль</th><th>Действия</th></tr></thead>
        <tbody>
          ${list.map(s => `
            <tr>
              <td><code>${esc(s.id)}</code></td>
              <td>${esc(s.host || "—")}</td>
              <td>${esc(s.dtlsPort ?? s.port ?? "—")}</td>
              <td>${esc(s.name || "—")}</td>
              <td>${esc(s.profileId || "—")}</td>
              <td>
                <button class="btn small" data-action="probe-server" data-id="${esc(s.id)}">Проверить</button>
                <button class="btn small" data-action="activate-server" data-id="${esc(s.id)}">Активировать</button>
                <button class="btn small" data-action="edit-server" data-id="${esc(s.id)}">Изменить</button>
                <button class="btn small danger" data-action="delete-server" data-id="${esc(s.id)}">Удалить</button>
              </td>
            </tr>`).join("")}
        </tbody>
      </table>`;
  } catch (e) {
    box.innerHTML = `<p class="error">Ошибка: ${esc(e.message)}</p>`;
  }
}

function showServerModal(server) {
  const isEdit = !!server;
  const profiles = state.cache.profiles || [];
  if (!isEdit && !profiles.length) {
    toast("Сначала создайте профиль", true);
    return;
  }
  const formHtml = `
    <form>
      <label>Профиль<select name="profileId" required ${isEdit ? "disabled" : ""}>
        ${profiles.map(p => `<option value="${esc(p.id)}" ${server?.profileId === p.id ? "selected" : ""}>${esc(p.name || p.id)}</option>`).join("")}
      </select></label>
      <label>Хост<input name="host" value="${esc(server?.host || "")}" required></label>
      <label>Порт<input name="dtlsPort" type="number" value="${esc(server?.dtlsPort ?? server?.port ?? 56000)}"></label>
      <label>Название<input name="name" value="${esc(server?.name || "")}"></label>
      <div class="row">
        <button type="submit" class="btn primary">Сохранить</button>
        <button type="button" class="btn" data-close-modal>Отмена</button>
      </div>
    </form>`;
  openModal(isEdit ? "Редактировать сервер" : "Новый сервер", formHtml, async (fd) => {
    const body = {
      host: fd.get("host"),
      dtlsPort: Number(fd.get("dtlsPort")),
      name: fd.get("name")
    };
    if (isEdit) {
      await api(`/api/v1/servers/${encodeURIComponent(server.id)}`, { method: "PATCH", body });
    } else {
      const profileId = fd.get("profileId");
      await api(`/api/v1/profiles/${encodeURIComponent(profileId)}/servers`, { method: "POST", body });
    }
    toast("Сервер сохранён");
    await loadServersPage();
  });
}

// ---------- Devices ----------
async function loadDevices() {
  const box = $("#devices-list");
  try {
    const data = await api("/api/v1/devices");
    const list = Array.isArray(data) ? data : (data.items || []);
    if (!list.length) {
      box.innerHTML = `<p class="muted">Устройства не найдены.</p>`;
      return;
    }
    box.innerHTML = `
      <table class="table">
        <thead><tr><th>IP</th><th>MAC</th><th>Имя</th><th>Интерфейс</th><th>Действия</th></tr></thead>
        <tbody>
          ${list.map(d => `
            <tr>
              <td>${esc(Array.isArray(d.ipv4) ? d.ipv4[0] : (d.ip || "—"))}</td>
              <td><code>${esc(d.mac || "—")}</code></td>
              <td>${esc(d.name || "—")}</td>
              <td>${esc(d.interface || "—")}</td>
              <td>
                <button class="btn small danger" data-action="delete-device" data-id="${esc(d.id || d.mac || "")}">Удалить</button>
              </td>
            </tr>`).join("")}
        </tbody>
      </table>`;
  } catch (e) {
    box.innerHTML = `<p class="error">Ошибка: ${esc(e.message)}</p>`;
  }
}

function showDeviceModal() {
  const formHtml = `
    <form>
      <label>IP<input name="ip" required placeholder="192.168.1.50"></label>
      <label>MAC<input name="mac" placeholder="aa:bb:cc:dd:ee:ff"></label>
      <label>Имя<input name="name"></label>
      <div class="row">
        <button type="submit" class="btn primary">Сохранить</button>
        <button type="button" class="btn" data-close-modal>Отмена</button>
      </div>
    </form>`;
  openModal("Добавить устройство", formHtml, async (fd) => {
    await api("/api/v1/devices", {
      method: "POST",
      body: { ip: fd.get("ip"), mac: fd.get("mac"), name: fd.get("name") }
    });
    toast("Устройство добавлено");
    await loadDevices();
  });
}

// ---------- Routing ----------
async function loadRouting() {
  const box = $("#routing-container");
  try {
    const [routing, rulesData, presetsData] = await Promise.all([
      api("/api/v1/routing"),
      api("/api/v1/routing/rules"),
      api("/api/v1/routing/presets")
    ]);
    const mode = routing.mode || "";
    const rules = Array.isArray(rulesData) ? rulesData : (rulesData.items || rulesData.rules || []);
    const presets = Array.isArray(presetsData) ? presetsData : (presetsData.items || presetsData.presets || []);

    box.innerHTML = `
      <div class="card">
        <p class="eyebrow">Режим маршрутизации</p>
        <select id="routing-mode">
          <option value="direct-default" ${mode === "direct-default" ? "selected" : ""}>direct-default</option>
          <option value="vpn-default" ${mode === "vpn-default" ? "selected" : ""}>vpn-default</option>
          <option value="exceptions-only" ${mode === "exceptions-only" ? "selected" : ""}>exceptions-only</option>
        </select>
        <button class="btn primary" data-action="apply-routing-mode">Применить</button>
      </div>
      <div class="card">
        <p class="eyebrow">Пресеты</p>
        ${presets.length ? `
          <table class="table">
            <thead><tr><th>ID</th><th>Название</th><th>Статус</th><th>Действия</th></tr></thead>
            <tbody>
              ${presets.map(p => `
                <tr>
                  <td><code>${esc(p.id || "—")}</code></td>
                  <td>${esc(p.name || p.title || "—")}</td>
                  <td>${p.enabled ? "вкл" : "выкл"}</td>
                  <td>
                    <button class="btn small" data-action="enable-preset" data-id="${esc(p.id)}">Вкл</button>
                    <button class="btn small" data-action="disable-preset" data-id="${esc(p.id)}">Выкл</button>
                    <button class="btn small" data-action="refresh-preset" data-id="${esc(p.id)}">Обновить</button>
                  </td>
                </tr>`).join("")}
            </tbody>
          </table>` : `<p class="muted">Пресетов нет.</p>`}
      </div>
      <div class="card">
        <p class="eyebrow">Правила</p>
        ${rules.length ? `
          <table class="table">
            <thead><tr><th>ID</th><th>Тип</th><th>Значение</th><th>Действие</th><th></th></tr></thead>
            <tbody>
              ${rules.map(r => `
                <tr>
                  <td><code>${esc(r.id || "—")}</code></td>
                  <td>${esc((r.selector && r.selector.type) || r.type || "—")}</td>
                  <td>${esc((r.selector && (r.selector.deviceId || r.selector.value)) || r.value || "—")}</td>
                  <td>${esc(r.action || "—")}</td>
                  <td><button class="btn small danger" data-action="delete-rule" data-id="${esc(r.id)}">Удалить</button></td>
                </tr>`).join("")}
            </tbody>
          </table>` : `<p class="muted">Правил нет.</p>`}
      </div>`;
  } catch (e) {
    box.innerHTML = `<p class="error">Ошибка: ${esc(e.message)}</p>`;
  }
}

// ---------- DNS ----------
async function loadDns() {
  const box = $("#dns-container");
  try {
    const [dns, listsData] = await Promise.all([
      api("/api/v1/dns"),
      api("/api/v1/dns/lists")
    ]);
    const lists = Array.isArray(listsData) ? listsData : (listsData.items || []);
    box.innerHTML = `
      <div class="card">
        <p class="eyebrow">Политики</p>
        <p>VPN resolver: <strong>${esc(dns.vpnResolver || "—")}</strong></p>
        <p>Direct resolver: <strong>${esc(dns.directResolver || "—")}</strong></p>
        <p>Leak protect: <strong>${dns.leakProtect ? "вкл" : "выкл"}</strong></p>
        ${Array.isArray(dns.warnings) && dns.warnings.length ? `<p class="warn">${dns.warnings.map(w => esc(w)).join("<br>")}</p>` : ""}
        <div class="row">
          <button class="btn" data-action="refresh-dns">Обновить DNS</button>
        </div>
      </div>
      <div class="card">
        <p class="eyebrow">Списки доменов</p>
        <table class="table">
          <thead><tr><th>ID</th><th>Название</th><th>Домены</th><th></th></tr></thead>
          <tbody>
            ${lists.map(l => `
              <tr>
                <td><code>${esc(l.id || "—")}</code></td>
                <td>${esc(l.name || "—")}</td>
                <td>${esc((l.domains || []).join(", "))}</td>
                <td><button class="btn small danger" data-action="delete-dns-list" data-id="${esc(l.id)}">Удалить</button></td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`;
  } catch (e) {
    box.innerHTML = `<p class="error">Ошибка: ${esc(e.message)}</p>`;
  }
}

// ---------- Logs ----------
async function loadLogs() {
  const box = $("#logs-list");
  const source = ($("#log-source") && $("#log-source").value) || "app";
  const level = ($("#log-level") && $("#log-level").value) || "";
  const qs = new URLSearchParams({ source, limit: "200" });
  if (level) qs.set("level", level);
  try {
    const data = await api(`/api/v1/logs?${qs}`);
    const items = data.items || [];
    if (!items.length) {
      box.innerHTML = `<p class="muted">Записей нет.</p>`;
      return;
    }
    box.innerHTML = `
      <table class="table">
        <thead><tr><th>Время</th><th>Уровень</th><th>Источник</th><th>Сообщение</th></tr></thead>
        <tbody>
          ${items.map(i => `
            <tr>
              <td>${esc(i.time || "—")}</td>
              <td>${esc(i.level || "—")}</td>
              <td>${esc(i.source || "—")}</td>
              <td>${esc(i.message || "—")}</td>
            </tr>`).join("")}
        </tbody>
      </table>`;
  } catch (e) {
    box.innerHTML = `<p class="error">Ошибка: ${esc(e.message)}</p>`;
  }
}

// ---------- Settings ----------
async function loadSettings() {
  const box = $("#settings-container");
  try {
    const s = await api("/api/v1/settings");
    box.innerHTML = `
      <form id="settings-form">
        <div class="card">
          <label>Режим по умолчанию
            <select name="defaultMode">
              <option value="raw" ${s.defaultMode === "raw" ? "selected" : ""}>raw</option>
              <option value="wireguard" ${s.defaultMode === "wireguard" ? "selected" : ""}>wireguard</option>
            </select>
          </label>
          <label>Автозапуск <input type="checkbox" name="autostart" ${s.autostart ? "checked" : ""}></label>
          <label>Kill Switch <input type="checkbox" name="killSwitch" ${s.killSwitch ? "checked" : ""}></label>
          <label>Защита DNS <input type="checkbox" name="dnsLeakProtect" ${s.dnsLeakProtect ? "checked" : ""}></label>
          <label>Порт панели <input name="listenPort" type="number" value="${esc(s.listenPort ?? 8787)}"></label>
          <label>Имя TUN <input name="tunName" value="${esc(s.tunName || "qwdtt0")}"></label>
          <label>Workers по умолчанию <input name="workersDefault" type="number" value="${esc(s.workersDefault ?? 4)}"></label>
          <div class="row">
            <button type="submit" class="btn primary">Сохранить</button>
          </div>
        </div>
      </form>
      <div class="card">
        <p class="eyebrow">Служебные действия</p>
        <div class="row">
          <button class="btn" data-action="rotate-device-id">Сменить device ID</button>
          <button class="btn" data-action="backup-settings">Бэкап</button>
          <a class="btn" href="/api/v1/settings/export" target="_blank">Экспорт</a>
        </div>
      </div>`;
    $("#settings-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      const body = {
        defaultMode: fd.get("defaultMode"),
        autostart: fd.get("autostart") === "on",
        killSwitch: fd.get("killSwitch") === "on",
        dnsLeakProtect: fd.get("dnsLeakProtect") === "on",
        listenPort: Number(fd.get("listenPort")),
        tunName: fd.get("tunName"),
        workersDefault: Number(fd.get("workersDefault"))
      };
      try {
        await api("/api/v1/settings", { method: "PATCH", body });
        toast("Настройки сохранены");
      } catch (e) {
        toast(e.message, true);
      }
    };
  } catch (e) {
    box.innerHTML = `<p class="error">Ошибка: ${esc(e.message)}</p>`;
  }
}

// ---------- Global Event Delegation ----------
document.addEventListener("click", async (ev) => {
  const el = ev.target.closest("[data-action]");
  if (!el) return;
  const action = el.dataset.action;
  const id = el.dataset.id;

  try {
    if (action === "connect") return actConnect();
    if (action === "disconnect") return actDisconnect();

    if (action === "add-profile") return showProfileModal();
    if (action === "import-profile") return showImportProfileModal();
    if (action === "refresh-profiles") return loadProfiles();
    if (action === "edit-profile") {
      const p = state.cache.profiles.find(x => String(x.id) === String(id));
      return showProfileModal(p);
    }
    if (action === "activate-profile") {
      await api(`/api/v1/profiles/${encodeURIComponent(id)}/activate`, { method: "POST" });
      toast("Профиль активирован");
      return loadProfiles();
    }
    if (action === "delete-profile") {
      if (!confirm("Удалить профиль?")) return;
      await api(`/api/v1/profiles/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast("Профиль удалён");
      return loadProfiles();
    }

    if (action === "add-server") return showServerModal();
    if (action === "refresh-servers") return loadServersPage();
    if (action === "edit-server") {
      const s = state.cache.servers.find(x => String(x.id) === String(id));
      return showServerModal(s);
    }
    if (action === "probe-server") {
      await api(`/api/v1/servers/${encodeURIComponent(id)}/probe`, { method: "POST" });
      toast("Проверка сервера запущена");
      return loadServersPage();
    }
    if (action === "activate-server") {
      await api(`/api/v1/servers/${encodeURIComponent(id)}/activate`, { method: "POST" });
      toast("Сервер активирован");
      return loadServersPage();
    }
    if (action === "delete-server") {
      if (!confirm("Удалить сервер?")) return;
      await api(`/api/v1/servers/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast("Сервер удалён");
      return loadServersPage();
    }

    if (action === "add-device") return showDeviceModal();
    if (action === "scan-devices") {
      await api("/api/v1/devices/scan", { method: "POST" });
      toast("Сканирование запущено");
      setTimeout(loadDevices, 1500);
      return;
    }
    if (action === "refresh-devices") return loadDevices();
    if (action === "delete-device") {
      if (!confirm("Удалить устройство?")) return;
      await api(`/api/v1/devices/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast("Устройство удалено");
      return loadDevices();
    }

    if (action === "apply-routing-mode") {
      const newMode = $("#routing-mode").value;
      await api("/api/v1/routing/mode", { method: "PUT", body: { mode: newMode } });
      toast("Режим применён");
      return loadRouting();
    }
    if (action === "enable-preset") {
      await api(`/api/v1/routing/presets/${encodeURIComponent(id)}/enable`, { method: "POST" });
      toast("Пресет включён");
      return loadRouting();
    }
    if (action === "disable-preset") {
      await api(`/api/v1/routing/presets/${encodeURIComponent(id)}/disable`, { method: "POST" });
      toast("Пресет выключен");
      return loadRouting();
    }
    if (action === "refresh-preset") {
      await api(`/api/v1/routing/presets/${encodeURIComponent(id)}/refresh`, { method: "POST" });
      toast("Пресет обновлён");
      return loadRouting();
    }
    if (action === "delete-rule") {
      if (!confirm("Удалить правило?")) return;
      await api(`/api/v1/routing/rules/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast("Правило удалено");
      return loadRouting();
    }

    if (action === "refresh-dns") {
      await api("/api/v1/dns/refresh", { method: "POST" });
      toast("DNS обновлён");
      return loadDns();
    }
    if (action === "delete-dns-list") {
      if (!confirm("Удалить список?")) return;
      await api(`/api/v1/dns/lists/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast("Список удалён");
      return loadDns();
    }

    if (action === "refresh-logs") return loadLogs();

    if (action === "rotate-device-id") {
      await api("/api/v1/settings/rotate-device-id", { method: "POST" });
      toast("device ID изменён");
      return loadSettings();
    }
    if (action === "backup-settings") {
      await api("/api/v1/settings/backup", { method: "POST" });
      toast("Бэкап создан");
      return;
    }
  } catch (e) {
    toast(e.message, true);
  }
});

boot();
