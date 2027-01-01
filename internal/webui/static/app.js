const state = { csrf: "", cache: { profiles: [], servers: [] }, timers: [], section: "profiles" };
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];

async function api(path, opts = {}) {
  const headers = { Accept: "application/json", ...(opts.headers || {}) };
  if (opts.body !== undefined && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  if (opts.method && opts.method !== "GET" && state.csrf) headers["X-CSRF-Token"] = state.csrf;
  const res = await fetch(path, { credentials: "same-origin", ...opts, headers });
  if (res.status === 204) return null;
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const msg = data?.error?.message || `${res.status} ${res.statusText}`;
    const err = new Error(msg); err.status = res.status; throw err;
  }
  return data;
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtBytes = (n) => { n = Number(n || 0); const u = ["Б", "КиБ", "МиБ", "ГиБ"]; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; };
const fmtBps = (n) => fmtBytes(n) + "/с";
const pill = (st) => `<span class="pill ${st === "CONNECTED" ? "on" : st === "ERROR" ? "bad" : "off"}">${esc(st || "—")}</span>`;
const normalizeWorkers = (n) => {
  n = Number(n) || 9;
  if (n < 9) n = 9;
  if (n > 108) n = 108;
  const r = Math.round(n / 9) * 9;
  return r < 9 ? 9 : r;
};

function toast(msg, isError = false) {
  let el = $("#toast");
  if (!el) { el = document.createElement("div"); el.id = "toast"; document.body.appendChild(el); }
  el.style.background = isError ? "#b91c1c" : "#065f46";
  el.textContent = msg; el.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => (el.hidden = true), 4000);
}
function closeModal() { const r = $("#modal-root"); if (r) r.innerHTML = ""; }
function openModal(title, html, onSubmit) {
  closeModal();
  const root = $("#modal-root") || document.body.appendChild(Object.assign(document.createElement("div"), { id: "modal-root" }));
  root.innerHTML = `<div class="modal-backdrop"><div class="modal"><h3>${esc(title)}</h3>${html}</div></div>`;
  const form = root.querySelector("form");
  if (form) form.onsubmit = async (ev) => {
    ev.preventDefault();
    try { await onSubmit(new FormData(form)); closeModal(); }
    catch (e) { toast(e.message, true); }
  };
  root.querySelectorAll("[data-close-modal]").forEach(b => (b.onclick = closeModal));
}

async function boot() {
  const origin = $("#origin-label"); if (origin) origin.textContent = location.origin;
  let setup = { required: true }, sess = { authenticated: false };
  try { setup = await api("/api/v1/auth/setup-required"); } catch {}
  try { sess = await api("/api/v1/auth/session"); } catch {}
  if (setup.required) return showAuth(true);
  if (!sess.authenticated) return showAuth(false);
  try { state.csrf = (await api("/api/v1/auth/csrf")).csrfToken; } catch { return showAuth(false); }
  showApp();
}
function showAuth(isSetup) {
  clearTimers();
  const auth = $("#auth"), app = $("#app");
  auth.hidden = false; auth.style.display = "grid";
  app.hidden = true; app.style.display = "none";
  $("#auth-lead").textContent = isSetup ? "Задайте пароль панели (не короче 8 символов)." : "Введите пароль панели.";
  $("#auth-password2-wrap").hidden = !isSetup;
  $("#auth-submit").textContent = isSetup ? "Создать пароль и войти" : "Войти";
  $("#auth-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const password = $("#auth-password").value;
    if (isSetup && password !== $("#auth-password2").value) {
      $("#auth-error").hidden = false; $("#auth-error").textContent = "Пароли не совпадают."; return;
    }
    try {
      const data = await api(isSetup ? "/api/v1/auth/setup" : "/api/v1/auth/login", { method: "POST", body: { password } });
      state.csrf = data.csrfToken; showApp();
    } catch (e) { $("#auth-error").hidden = false; $("#auth-error").textContent = e.message; }
  };
}
function showApp() {
  clearTimers();
  const auth = $("#auth"), app = $("#app");
  auth.hidden = true; auth.style.display = "none";
  app.hidden = false; app.style.display = "flex";
  $("#logout").onclick = async () => { try { await api("/api/v1/auth/logout", { method: "POST" }); } catch {} state.csrf = ""; showAuth(false); };
  $("#theme-toggle").onclick = toggleTheme;
  $("#btn-connect-top").onclick = actConnect;
  $("#btn-disconnect-top").onclick = actDisconnect;
  $$("#nav .nav-item").forEach(b => b.onclick = () => switchSection(b.dataset.section));
  switchSection("profiles");
  refreshTop();
  loadDashboard();
  state.timers.push(setInterval(refreshTop, 5000));
  state.timers.push(setInterval(loadDashboard, 5000));
}
function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", cur);
  localStorage.setItem("qwdtt-theme", cur);
}
async function refreshTop() {
  try {
    const st = await api("/api/v1/status");
    $("#top-status").innerHTML = `${pill(st.state)} <span class="muted">${esc(st.profileName || st.serverHost || "")}</span>`;
  } catch (e) { if (e.status === 401) showAuth(false); }
}
function switchSection(name) {
  state.section = name;
  $$("#nav .nav-item").forEach(b => b.classList.toggle("active", b.dataset.section === name));
  $$(".panel").forEach(p => p.hidden = p.dataset.panel !== name);
  if (name === "profiles") loadProfileServerList();
  if (name === "routing") loadRouting();
  if (name === "dns") loadDns();
  if (name === "logs") loadLogs();
  if (name === "settings") loadSettings();
}

async function loadDashboard() {
  try {
    const [st, stat] = await Promise.all([api("/api/v1/status"), api("/api/v1/statistics")]);
    $("#card-state").innerHTML = `
      <p class="eyebrow">Состояние</p>
      <h3>${pill(st.state)}</h3>
      <p>${esc(st.profileName || "Профиль не выбран")}<br><span class="muted">${esc(st.serverHost || "")} · ${esc(st.mode || "")}</span></p>
      <div class="row">
        <button class="btn primary" data-action="connect">Подключить</button>
        <button class="btn" data-action="disconnect">Отключить</button>
      </div>`;
    $("#card-traffic").innerHTML = `
      <p class="eyebrow">Трафик</p>
      <p>Приём: <strong>${fmtBytes(stat.rxBytes)}</strong> · ${fmtBps(stat.rxBps)}</p>
      <p>Отдача: <strong>${fmtBytes(stat.txBytes)}</strong> · ${fmtBps(stat.txBps)}</p>
      <p class="muted">TUN ${esc(stat.tunName || "opkgtun0")} · ${stat.tunUp ? "поднят" : "нет интерфейса"}</p>`;
    $("#card-session").innerHTML = `
      <p class="eyebrow">Сессия</p>
      <p>Uptime: ${esc(stat.uptimeSeconds || 0)} с</p>
      <p>Переподключений: ${esc(stat.reconnectCount || 0)}</p>
      <p class="muted">${stat.lastError ? "Последняя ошибка: " + esc(stat.lastError) : "Ошибок нет"}</p>`;
  } catch {}
}

async function loadProfileServerList() {
  const box = $("#profile-server-list");
  try {
    const [pData, sData] = await Promise.all([api("/api/v1/profiles"), api("/api/v1/servers")]);
    const profiles = Array.isArray(pData) ? pData : (pData.items || []);
    const servers = Array.isArray(sData) ? sData : (sData.items || []);
    state.cache.profiles = profiles; state.cache.servers = servers;
    box.innerHTML = `
      <table class="table">
        <thead><tr><th>Профиль</th><th>Хост</th><th>Порт</th><th>Режим</th><th>Статус</th><th></th></tr></thead>
        <tbody>${profiles.map(p => `<tr>
          <td>${esc(p.name || p.id)}</td><td>${esc(p.host || "—")}</td><td>${esc(p.dtlsPort ?? "—")}</td><td>${esc(p.mode || "—")}</td>
          <td>${p.active ? "<span class='pill on'>активен</span>" : "<span class='pill off'>неактивен</span>"}</td>
          <td class="row">
            <button class="btn small" data-action="activate-profile" data-id="${esc(p.id)}">Активировать</button>
            <button class="btn small" data-action="edit-profile" data-id="${esc(p.id)}">Изменить</button>
            <button class="btn small danger" data-action="delete-profile" data-id="${esc(p.id)}">Удалить</button>
          </td></tr>`).join("")}</tbody>
      </table>
      <h3 style="margin-top:16px">Серверы</h3>
      <table class="table">
        <thead><tr><th>ID</th><th>Хост</th><th>Порт</th><th>Профиль</th><th></th></tr></thead>
        <tbody>${servers.map(s => `<tr>
          <td><code>${esc(s.id)}</code></td><td>${esc(s.host || "—")}</td><td>${esc(s.dtlsPort ?? s.port ?? "—")}</td><td>${esc(s.profileId || "—")}</td>
          <td class="row">
            <button class="btn small" data-action="probe-server" data-id="${esc(s.id)}">Проверить</button>
            <button class="btn small danger" data-action="delete-server" data-id="${esc(s.id)}">Удалить</button>
          </td></tr>`).join("")}</tbody>
      </table>`;
  } catch (e) { box.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

async function actConnect() { try { await api("/api/v1/connect", { method: "POST" }); toast("Команда подключения отправлена"); await loadDashboard(); } catch (e) { toast(e.message, true); } }
async function actDisconnect() { try { await api("/api/v1/disconnect", { method: "POST" }); toast("Отключено"); await loadDashboard(); } catch (e) { toast(e.message, true); } }

function showProfileModal(profile) {
  const isEdit = !!profile;
  const w = normalizeWorkers(profile?.workers ?? 9);
  const html = `<form>
    <label>Название<input name="name" value="${esc(profile?.name || "")}" required></label>
    <label>Хост<input name="host" value="${esc(profile?.host || "")}" required></label>
    <label>DTLS порт<input name="dtlsPort" type="number" value="${esc(profile?.dtlsPort ?? 56000)}"></label>
    <label>WG порт<input name="wgPort" type="number" value="${esc(profile?.wgPort ?? "")}"></label>
    <label>Listen порт<input name="listenPort" type="number" value="${esc(profile?.listenPort ?? 9000)}"></label>
    <label>Пароль<input name="password" type="password" ${isEdit ? "" : "required"}></label>
    <label>Хеши (через запятую, необязательно)<input name="hashes" placeholder="оставьте пустым для VK Teams"></label>
    <label>Workers: <span id="workers-val">${w}</span>
      <input name="workers" type="range" min="9" max="108" step="9" value="${w}"
             oninput="document.getElementById('workers-val').textContent=this.value">
    </label>
    <label>Режим<select name="mode">
      <option value="inherit" ${profile?.mode === "inherit" ? "selected" : ""}>inherit</option>
      <option value="raw" ${profile?.mode === "raw" ? "selected" : ""}>raw</option>
      <option value="wireguard" ${profile?.mode === "wireguard" ? "selected" : ""}>wireguard</option>
    </select></label>
    <div class="row"><button class="btn primary">Сохранить</button><button type="button" class="btn" data-close-modal>Отмена</button></div>
  </form>`;
  openModal(isEdit ? "Редактировать профиль" : "Новый профиль", html, async (fd) => {
    const hashes = (fd.get("hashes") || "").split(",").map(s => s.trim()).filter(Boolean);
    const body = {
      name: fd.get("name"), host: fd.get("host"),
      dtlsPort: Number(fd.get("dtlsPort")) || 56000,
      wgPort: Number(fd.get("wgPort")) || undefined,
      listenPort: Number(fd.get("listenPort")) || 9000,
      password: fd.get("password") || undefined,
      hashes: hashes.length ? hashes : undefined,
      workers: normalizeWorkers(Number(fd.get("workers"))), mode: fd.get("mode")
    };
    Object.keys(body).forEach(k => body[k] === undefined && delete body[k]);
    if (isEdit) await api(`/api/v1/profiles/${encodeURIComponent(profile.id)}`, { method: "PATCH", body });
    else await api("/api/v1/profiles", { method: "POST", body });
    toast("Профиль сохранён"); await loadProfileServerList();
  });
}

function showServerModal() {
  const profiles = state.cache.profiles || [];
  if (!profiles.length) return toast("Сначала создайте профиль", true);
  const html = `<form>
    <label>Профиль<select name="profileId" required>${profiles.map(p => `<option value="${esc(p.id)}">${esc(p.name || p.id)}</option>`).join("")}</select></label>
    <label>Хост<input name="host" required></label>
    <label>Порт<input name="dtlsPort" type="number" value="56000"></label>
    <label>Название<input name="name"></label>
    <div class="row"><button class="btn primary">Сохранить</button><button type="button" class="btn" data-close-modal>Отмена</button></div>
  </form>`;
  openModal("Новый сервер", html, async (fd) => {
    const body = { host: fd.get("host"), dtlsPort: Number(fd.get("dtlsPort")), name: fd.get("name") };
    await api(`/api/v1/profiles/${encodeURIComponent(fd.get("profileId"))}/servers`, { method: "POST", body });
    toast("Сервер сохранён"); await loadProfileServerList();
  });
}

document.addEventListener("click", async (ev) => {
  const el = ev.target.closest("[data-action]");
  if (!el) return;
  const action = el.dataset.action, id = el.dataset.id;
  try {
    if (action === "connect") return actConnect();
    if (action === "disconnect") return actDisconnect();
    if (action === "add-profile") return showProfileModal();
    if (action === "add-server") return showServerModal();
    if (action === "edit-profile") return showProfileModal(state.cache.profiles.find(x => String(x.id) === String(id)));
    if (action === "activate-profile") { await api(`/api/v1/profiles/${encodeURIComponent(id)}/activate`, { method: "POST" }); toast("Профиль активирован"); return loadProfileServerList(); }
    if (action === "delete-profile") { if (!confirm("Удалить профиль?")) return; await api(`/api/v1/profiles/${encodeURIComponent(id)}`, { method: "DELETE" }); toast("Профиль удалён"); return loadProfileServerList(); }
    if (action === "probe-server") { await api(`/api/v1/servers/${encodeURIComponent(id)}/probe`, { method: "POST" }); toast("Проверка запущена"); return loadProfileServerList(); }
    if (action === "delete-server") { if (!confirm("Удалить сервер?")) return; await api(`/api/v1/servers/${encodeURIComponent(id)}`, { method: "DELETE" }); toast("Сервер удалён"); return loadProfileServerList(); }
    if (action === "refresh-logs") return loadLogs();
    if (action === "apply-routing-mode") { await api("/api/v1/routing/mode", { method: "PUT", body: { mode: $("#routing-mode").value } }); toast("Режим применён"); return loadRouting(); }
    if (action === "enable-preset" || action === "disable-preset") { await api(`/api/v1/routing/presets/${encodeURIComponent(id)}/${action.replace("-preset", "")}`, { method: "POST" }); toast("Пресет обновлён"); return loadRouting(); }
    if (action === "delete-rule") { if (!confirm("Удалить правило?")) return; await api(`/api/v1/routing/rules/${encodeURIComponent(id)}`, { method: "DELETE" }); toast("Правило удалено"); return loadRouting(); }
    if (action === "refresh-dns") { await api("/api/v1/dns/refresh", { method: "POST" }); toast("DNS обновлён"); return loadDns(); }
    if (action === "delete-dns-list") { if (!confirm("Удалить список?")) return; await api(`/api/v1/dns/lists/${encodeURIComponent(id)}`, { method: "DELETE" }); toast("Список удалён"); return loadDns(); }
  } catch (e) { toast(e.message, true); }
});

async function loadRouting() {
  const box = $("#routing-container");
  try {
    const [routing, rulesData, presetsData] = await Promise.all([api("/api/v1/routing"), api("/api/v1/routing/rules"), api("/api/v1/routing/presets")]);
    const mode = routing.mode || "";
    const rules = Array.isArray(rulesData) ? rulesData : (rulesData.items || []);
    const presets = Array.isArray(presetsData) ? presetsData : (presetsData.items || []);
    box.innerHTML = `<div class="row"><select id="routing-mode" class="btn">
      <option value="direct-default" ${mode === "direct-default" ? "selected" : ""}>direct-default</option>
      <option value="vpn-default" ${mode === "vpn-default" ? "selected" : ""}>vpn-default</option>
      <option value="exceptions-only" ${mode === "exceptions-only" ? "selected" : ""}>exceptions-only</option>
    </select><button class="btn primary" data-action="apply-routing-mode">Применить</button></div>
    <h3>Пресеты</h3>
    ${presets.length ? `<table class="table"><thead><tr><th>ID</th><th>Название</th><th>Статус</th><th></th></tr></thead><tbody>
      ${presets.map(p => `<tr><td><code>${esc(p.id)}</code></td><td>${esc(p.name || "—")}</td><td>${p.enabled ? "вкл" : "выкл"}</td>
      <td class="row"><button class="btn small" data-action="enable-preset" data-id="${esc(p.id)}">Вкл</button><button class="btn small" data-action="disable-preset" data-id="${esc(p.id)}">Выкл</button></td></tr>`).join("")}
    </tbody></table>` : `<p class="muted">Пресетов нет.</p>`}
    <h3>Правила</h3>
    ${rules.length ? `<table class="table"><thead><tr><th>ID</th><th>Тип</th><th>Значение</th><th>Действие</th><th></th></tr></thead><tbody>
      ${rules.map(r => `<tr><td><code>${esc(r.id)}</code></td><td>${esc(r.type || "—")}</td><td>${esc(r.value || "—")}</td><td>${esc(r.action || "—")}</td>
      <td><button class="btn small danger" data-action="delete-rule" data-id="${esc(r.id)}">Удалить</button></td></tr>`).join("")}
    </tbody></table>` : `<p class="muted">Правил нет.</p>`}`;
  } catch (e) { box.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

async function loadDns() {
  const box = $("#dns-container");
  try {
    const [dns, listsData] = await Promise.all([api("/api/v1/dns"), api("/api/v1/dns/lists")]);
    const lists = Array.isArray(listsData) ? listsData : (listsData.items || []);
    box.innerHTML = `<p>VPN resolver: <strong>${esc(dns.vpnResolver || "—")}</strong></p>
      <p>Direct resolver: <strong>${esc(dns.directResolver || "—")}</strong></p>
      <p>Leak protect: <strong>${dns.leakProtect ? "вкл" : "выкл"}</strong></p>
      <div class="row"><button class="btn small" data-action="refresh-dns">Обновить DNS</button></div>
      <h3>Списки доменов</h3>
      <table class="table"><thead><tr><th>ID</th><th>Название</th><th>Домены</th><th></th></tr></thead><tbody>
        ${lists.map(l => `<tr><td><code>${esc(l.id)}</code></td><td>${esc(l.name || "—")}</td><td>${esc((l.domains || []).join(", "))}</td>
        <td><button class="btn small danger" data-action="delete-dns-list" data-id="${esc(l.id)}">Удалить</button></td></tr>`).join("")}
      </tbody></table>`;
  } catch (e) { box.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

async function loadLogs() {
  const box = $("#logs-list");
  const source = $("#log-source")?.value || "app";
  try {
    const data = await api(`/api/v1/logs?source=${source}&limit=200`);
    const items = data.items || [];
    box.innerHTML = items.length ? `<table class="table"><thead><tr><th>Время</th><th>Уровень</th><th>Источник</th><th>Сообщение</th></tr></thead><tbody>
      ${items.map(i => `<tr><td>${esc(i.time)}</td><td>${esc(i.level)}</td><td>${esc(i.source)}</td><td>${esc(i.message)}</td></tr>`).join("")}
    </tbody></table>` : `<p class="muted">Записей нет.</p>`;
  } catch (e) { box.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

async function loadSettings() {
  const box = $("#settings-container");
  try {
    const s = await api("/api/v1/settings");
    const w = normalizeWorkers(s.workersDefault ?? 9);
    box.innerHTML = `<form id="settings-form" class="form">
      <label>Режим по умолчанию<select name="defaultMode">
        <option value="raw" ${s.defaultMode === "raw" ? "selected" : ""}>raw</option>
        <option value="wireguard" ${s.defaultMode === "wireguard" ? "selected" : ""}>wireguard</option>
      </select></label>
      <label>Автозапуск <input type="checkbox" name="autostart" ${s.autostart ? "checked" : ""}></label>
      <label>Kill Switch <input type="checkbox" name="killSwitch" ${s.killSwitch ? "checked" : ""}></label>
      <label>Защита DNS <input type="checkbox" name="dnsLeakProtect" ${s.dnsLeakProtect ? "checked" : ""}></label>
      <label>Порт панели <input name="listenPort" type="number" value="${esc(s.listenPort ?? 8787)}"></label>
      <label>Имя TUN <input name="tunName" value="${esc(s.tunName || "opkgtun0")}"></label>
      <label>Workers по умолчанию: <span id="workers-def-val">${w}</span>
        <input name="workersDefault" type="range" min="9" max="108" step="9" value="${w}"
               oninput="document.getElementById('workers-def-val').textContent=this.value">
      </label>
      <div class="row"><button class="btn primary">Сохранить</button></div>
    </form>`;
    $("#settings-form").onsubmit = async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      const body = { defaultMode: fd.get("defaultMode"), autostart: fd.get("autostart") === "on", killSwitch: fd.get("killSwitch") === "on", dnsLeakProtect: fd.get("dnsLeakProtect") === "on", listenPort: Number(fd.get("listenPort")), tunName: fd.get("tunName"), workersDefault: normalizeWorkers(Number(fd.get("workersDefault"))) };
      try { await api("/api/v1/settings", { method: "PATCH", body }); toast("Настройки сохранены"); }
      catch (e) { toast(e.message, true); }
    };
  } catch (e) { box.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

function clearTimers() { state.timers.forEach(clearInterval); state.timers = []; }

document.documentElement.setAttribute("data-theme", localStorage.getItem("qwdtt-theme") || "dark");
boot();