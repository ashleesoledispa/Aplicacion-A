/* RestoAdmin - Sistema A (Gestión de Restaurante)
 * Prototipo Sprint 1: los datos se guardan en el navegador (localStorage).
 * Controles de seguridad incluidos:
 *  - Contraseñas guardadas como hash SHA-256 con sal (nunca en texto plano)
 *  - Bloqueo de la cuenta tras 5 intentos fallidos (2 minutos)
 *  - Sesión con expiración por inactividad (30 minutos)
 *  - Control de acceso por roles (admin, mesero, cocina)
 *  - Validación de entradas y render sin innerHTML (evita XSS)
 *  - Content-Security-Policy y cabeceras de seguridad (vercel.json)
 */
"use strict";

const DB_KEY = "restoadmin_db_v1";
const SESSION_KEY = "restoadmin_session";
const MAX_ATTEMPTS = 5;
const LOCK_MS = 2 * 60 * 1000;
const SESSION_MS = 30 * 60 * 1000;

const PERMISOS = {
  admin: ["inicio", "mesas", "menu", "pedidos", "usuarios"],
  mesero: ["inicio", "mesas", "pedidos"],
  cocina: ["inicio", "pedidos"],
};
const VISTAS = { inicio: "Inicio", mesas: "Mesas", menu: "Menú", pedidos: "Pedidos", usuarios: "Usuarios" };
const ESTADOS_MESA = ["libre", "ocupada", "reservada"];
const ESTADOS_PEDIDO = ["pendiente", "en-preparacion", "listo", "entregado"];
const NOMBRE_ESTADO = { "en-preparacion": "en preparación" };

let db = null;
let vista = "inicio";
let pedidoTemp = [];

/* ---------- utilidades ---------- */
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c))); // texto siempre escapado
  }
  return el;
}
const $ = (id) => document.getElementById(id);
const money = (n) => "$" + Number(n).toFixed(2);
const uid = () => crypto.getRandomValues(new Uint32Array(2)).join("");
const limpiar = (s, max = 60) => String(s || "").trim().replace(/[<>]/g, "").slice(0, max);
const badge = (estado) => h("span", { class: "badge b-" + estado }, NOMBRE_ESTADO[estado] || estado);

async function hashPassword(password, salt) {
  const data = new TextEncoder().encode(salt + ":" + password);
  const buf = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function newSalt() {
  return [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function passwordValida(p) {
  return p.length >= 8 && /[A-Z]/.test(p) && /[a-z]/.test(p) && /\d/.test(p) && /[^A-Za-z0-9]/.test(p);
}

/* ---------- datos ---------- */
function guardar() { localStorage.setItem(DB_KEY, JSON.stringify(db)); }

async function crearUsuario(usuario, password, rol) {
  const salt = newSalt();
  return { id: uid(), usuario, rol, salt, hash: await hashPassword(password, salt), intentos: 0, bloqueadoHasta: 0 };
}

async function cargarDB() {
  try { db = JSON.parse(localStorage.getItem(DB_KEY)); } catch { db = null; }
  if (db && db.usuarios) return;
  db = {
    usuarios: [
      await crearUsuario("admin", "Admin123!", "admin"),
      await crearUsuario("mesero", "Mesero123!", "mesero"),
      await crearUsuario("cocina", "Cocina123!", "cocina"),
    ],
    mesas: [1, 2, 3, 4, 5, 6].map((n) => ({ id: uid(), numero: n, capacidad: n <= 2 ? 2 : n <= 4 ? 4 : 6, estado: "libre" })),
    menu: [
      { id: uid(), nombre: "Philly Cheesesteak", precio: 8.5, disponible: true },
      { id: uid(), nombre: "Hamburguesa clásica", precio: 7.0, disponible: true },
      { id: uid(), nombre: "Papas fritas", precio: 2.5, disponible: true },
      { id: uid(), nombre: "Limonada", precio: 1.75, disponible: true },
      { id: uid(), nombre: "Brownie con helado", precio: 3.5, disponible: false },
    ],
    pedidos: [],
  };
  db.mesas[2].estado = "reservada";
  guardar();
}

/* ---------- sesión ---------- */
function getSesion() {
  try {
    const s = JSON.parse(sessionStorage.getItem(SESSION_KEY));
    if (!s || Date.now() > s.expira) { sessionStorage.removeItem(SESSION_KEY); return null; }
    const u = db.usuarios.find((x) => x.id === s.userId);
    return u ? { ...s, usuario: u.usuario, rol: u.rol } : null;
  } catch { return null; }
}
function renovarSesion() {
  const s = getSesion();
  if (s) sessionStorage.setItem(SESSION_KEY, JSON.stringify({ userId: s.userId, expira: Date.now() + SESSION_MS }));
}
function puede(v) { const s = getSesion(); return !!s && PERMISOS[s.rol].includes(v); }

async function login(e) {
  e.preventDefault();
  const msg = $("login-msg");
  const usuario = limpiar($("login-user").value, 30).toLowerCase();
  const pass = $("login-pass").value;
  const u = db.usuarios.find((x) => x.usuario === usuario);
  const error = "Usuario o contraseña incorrectos."; // mensaje genérico: no revela si el usuario existe

  if (u && u.bloqueadoHasta > Date.now()) {
    const seg = Math.ceil((u.bloqueadoHasta - Date.now()) / 1000);
    msg.textContent = `Cuenta bloqueada por intentos fallidos. Intenta en ${seg} s.`;
    return;
  }
  if (!u || (await hashPassword(pass, u.salt)) !== u.hash) {
    if (u) {
      u.intentos += 1;
      if (u.intentos >= MAX_ATTEMPTS) { u.bloqueadoHasta = Date.now() + LOCK_MS; u.intentos = 0; }
      guardar();
    }
    msg.textContent = error;
    return;
  }
  u.intentos = 0; u.bloqueadoHasta = 0; guardar();
  sessionStorage.setItem(SESSION_KEY, JSON.stringify({ userId: u.id, expira: Date.now() + SESSION_MS }));
  $("login-form").reset(); msg.textContent = "";
  vista = "inicio";
  render();
}
function logout() { sessionStorage.removeItem(SESSION_KEY); pedidoTemp = []; render(); }

/* ---------- render principal ---------- */
function render() {
  const s = getSesion();
  $("login-view").classList.toggle("hidden", !!s);
  $("app-view").classList.toggle("hidden", !s);
  if (!s) return;
  if (!puede(vista)) vista = "inicio";

  $("session-info").textContent = `${s.usuario} (${s.rol})`;
  const nav = $("nav"); nav.replaceChildren();
  PERMISOS[s.rol].forEach((v) =>
    nav.append(h("button", { class: v === vista ? "active" : "", onclick: () => { vista = v; renovarSesion(); render(); } }, VISTAS[v])));

  const main = $("main"); main.replaceChildren();
  const vistas = { inicio: vInicio, mesas: vMesas, menu: vMenu, pedidos: vPedidos, usuarios: vUsuarios };
  main.append(vistas[vista](s));
}

/* ---------- vistas ---------- */
function vInicio(s) {
  const c = (arr, f) => arr.filter(f).length;
  const ventas = db.pedidos.filter((p) => p.estado === "entregado").reduce((a, p) => a + p.total, 0);
  return h("div", {},
    h("h2", {}, `Hola, ${s.usuario}`),
    h("div", { class: "stats" },
      stat(c(db.mesas, (m) => m.estado === "libre"), "Mesas libres"),
      stat(c(db.mesas, (m) => m.estado === "ocupada"), "Mesas ocupadas"),
      stat(c(db.mesas, (m) => m.estado === "reservada"), "Mesas reservadas (ReservaYa)"),
      stat(c(db.pedidos, (p) => p.estado !== "entregado"), "Pedidos activos"),
      stat(money(ventas), "Ventas entregadas")),
    h("div", { class: "card" },
      h("h3", {}, "Integración con el Sistema B (ReservaYa)"),
      h("p", { class: "muted" }, "Las mesas en estado \"reservada\" corresponden a reservas confirmadas en ReservaYa. En el Sprint 3 esta información llegará por la API REST de integración (HTTPS + JWT + API key).")));
}
function stat(n, l) { return h("div", { class: "stat" }, h("div", { class: "n" }, n), h("div", { class: "l" }, l)); }

function vMesas(s) {
  const esAdmin = s.rol === "admin";
  const wrap = h("div", {}, h("h2", {}, "Mesas"));
  if (esAdmin) {
    const num = h("input", { type: "number", min: "1", max: "200", required: true });
    const cap = h("input", { type: "number", min: "1", max: "20", required: true });
    wrap.append(h("form", { class: "card section form-row", onsubmit: (e) => {
      e.preventDefault();
      const n = parseInt(num.value, 10), k = parseInt(cap.value, 10);
      if (!(n >= 1 && n <= 200 && k >= 1 && k <= 20)) return alertar("Datos de mesa inválidos.");
      if (db.mesas.some((m) => m.numero === n)) return alertar("Ya existe una mesa con ese número.");
      db.mesas.push({ id: uid(), numero: n, capacidad: k, estado: "libre" });
      db.mesas.sort((a, b) => a.numero - b.numero); guardar(); render();
    } },
      h("label", {}, "Número de mesa", num), h("label", {}, "Capacidad (personas)", cap),
      h("button", { class: "btn primary", type: "submit" }, "Agregar mesa")));
  }
  wrap.append(h("div", { class: "grid" }, db.mesas.map((m) => {
    const sel = h("select", { onchange: (e) => { m.estado = ESTADOS_MESA.includes(e.target.value) ? e.target.value : m.estado; guardar(); render(); } },
      ESTADOS_MESA.map((st) => h("option", { value: st, selected: st === m.estado }, st)));
    return h("div", { class: "mesa " + m.estado },
      h("h3", {}, `Mesa ${m.numero}`),
      h("div", { class: "muted" }, `${m.capacidad} personas`),
      badge(m.estado), sel,
      esAdmin ? h("button", { class: "btn small danger", onclick: () => {
        if (confirm(`¿Eliminar la mesa ${m.numero}?`)) { db.mesas = db.mesas.filter((x) => x.id !== m.id); guardar(); render(); }
      } }, "Eliminar") : null);
  })));
  return wrap;
}

function vMenu() {
  const nombre = h("input", { type: "text", maxlength: "60", required: true });
  const precio = h("input", { type: "number", min: "0.01", max: "999", step: "0.01", required: true });
  return h("div", {},
    h("h2", {}, "Menú"),
    h("form", { class: "card section form-row", onsubmit: (e) => {
      e.preventDefault();
      const n = limpiar(nombre.value), p = parseFloat(precio.value);
      if (n.length < 2 || !(p > 0 && p < 1000)) return alertar("Nombre o precio inválido.");
      db.menu.push({ id: uid(), nombre: n, precio: Math.round(p * 100) / 100, disponible: true }); guardar(); render();
    } },
      h("label", {}, "Plato", nombre), h("label", {}, "Precio (USD)", precio),
      h("button", { class: "btn primary", type: "submit" }, "Agregar plato")),
    h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Plato"), h("th", {}, "Precio"), h("th", {}, "Estado"), h("th", {}, "Acciones"))),
      h("tbody", {}, db.menu.map((p) => h("tr", {},
        h("td", {}, p.nombre), h("td", {}, money(p.precio)),
        h("td", {}, badge(p.disponible ? "disponible" : "agotado")),
        h("td", {}, h("div", { class: "actions" },
          h("button", { class: "btn small", onclick: () => { p.disponible = !p.disponible; guardar(); render(); } }, p.disponible ? "Marcar agotado" : "Marcar disponible"),
          h("button", { class: "btn small danger", onclick: () => {
            if (confirm(`¿Eliminar "${p.nombre}"?`)) { db.menu = db.menu.filter((x) => x.id !== p.id); guardar(); render(); }
          } }, "Eliminar"))))))));
}

function vPedidos(s) {
  const wrap = h("div", {}, h("h2", {}, "Pedidos"));
  if (s.rol !== "cocina") wrap.append(formPedido(s));
  const activos = [...db.pedidos].reverse();
  wrap.append(h("table", {},
    h("thead", {}, h("tr", {}, h("th", {}, "Mesa"), h("th", {}, "Detalle"), h("th", {}, "Total"), h("th", {}, "Estado"), h("th", {}, "Acción"))),
    h("tbody", {}, activos.length === 0
      ? h("tr", {}, h("td", { colspan: "5", class: "muted" }, "No hay pedidos todavía."))
      : activos.map((p) => {
        const i = ESTADOS_PEDIDO.indexOf(p.estado);
        const sig = ESTADOS_PEDIDO[i + 1];
        // cocina: pendiente -> en preparación -> listo; mesero/admin: listo -> entregado
        const permitido = sig && (s.rol === "admin" || (s.rol === "cocina" && i < 2) || (s.rol === "mesero" && i === 2));
        return h("tr", {},
          h("td", {}, `Mesa ${p.mesa}`),
          h("td", {}, h("ul", { class: "items-list" }, p.items.map((it) => h("li", {}, `${it.cantidad} × ${it.nombre}`))),
            h("div", { class: "muted" }, `por ${p.creadoPor} · ${new Date(p.fecha).toLocaleString("es-EC")}`)),
          h("td", {}, money(p.total)),
          h("td", {}, badge(p.estado)),
          h("td", {}, permitido ? h("button", { class: "btn small primary", onclick: () => { p.estado = sig; guardar(); render(); } }, `Pasar a: ${NOMBRE_ESTADO[sig] || sig}`) : "—"));
      }))));
  return wrap;
}

function formPedido(s) {
  const mesasOk = db.mesas.filter((m) => m.estado !== "reservada");
  const platos = db.menu.filter((p) => p.disponible);
  const mesa = h("select", {}, mesasOk.map((m) => h("option", { value: m.id }, `Mesa ${m.numero} (${m.estado})`)));
  const plato = h("select", {}, platos.map((p) => h("option", { value: p.id }, `${p.nombre} · ${money(p.precio)}`)));
  const cant = h("input", { type: "number", min: "1", max: "20", value: "1" });
  const total = pedidoTemp.reduce((a, it) => a + it.precio * it.cantidad, 0);

  return h("div", { class: "card section" },
    h("h3", {}, "Nuevo pedido"),
    h("div", { class: "form-row" },
      h("label", {}, "Mesa", mesa), h("label", {}, "Plato", plato), h("label", {}, "Cantidad", cant),
      h("button", { class: "btn", type: "button", onclick: () => {
        const p = db.menu.find((x) => x.id === plato.value && x.disponible);
        const c = parseInt(cant.value, 10);
        if (!p || !(c >= 1 && c <= 20)) return alertar("Plato o cantidad inválida.");
        const ex = pedidoTemp.find((it) => it.id === p.id);
        if (ex) ex.cantidad = Math.min(20, ex.cantidad + c); else pedidoTemp.push({ id: p.id, nombre: p.nombre, precio: p.precio, cantidad: c });
        render();
      } }, "Añadir")),
    pedidoTemp.length ? h("ul", { class: "items-list" }, pedidoTemp.map((it) => h("li", {}, `${it.cantidad} × ${it.nombre} = ${money(it.precio * it.cantidad)}`))) : h("p", { class: "muted" }, "Añade platos al pedido."),
    h("div", { class: "form-row" },
      h("span", { class: "total" }, `Total: ${money(total)}`),
      h("button", { class: "btn primary", type: "button", disabled: !pedidoTemp.length, onclick: () => {
        const m = db.mesas.find((x) => x.id === mesa.value && x.estado !== "reservada");
        if (!m) return alertar("Selecciona una mesa válida.");
        db.pedidos.push({ id: uid(), mesa: m.numero, items: pedidoTemp, total: Math.round(total * 100) / 100, estado: "pendiente", creadoPor: s.usuario, fecha: Date.now() });
        m.estado = "ocupada"; pedidoTemp = []; guardar(); render();
      } }, "Enviar a cocina"),
      pedidoTemp.length ? h("button", { class: "btn", type: "button", onclick: () => { pedidoTemp = []; render(); } }, "Vaciar") : null));
}

function vUsuarios(s) {
  const usuario = h("input", { type: "text", maxlength: "30", required: true });
  const pass = h("input", { type: "password", maxlength: "64", required: true });
  const rol = h("select", {}, Object.keys(PERMISOS).map((r) => h("option", { value: r }, r)));
  return h("div", {},
    h("h2", {}, "Usuarios"),
    h("form", { class: "card section form-row", onsubmit: async (e) => {
      e.preventDefault();
      const u = limpiar(usuario.value, 30).toLowerCase();
      if (!/^[a-z0-9_.]{3,30}$/.test(u)) return alertar("Usuario: 3 a 30 caracteres (letras, números, _ o .).");
      if (db.usuarios.some((x) => x.usuario === u)) return alertar("Ese usuario ya existe.");
      if (!passwordValida(pass.value)) return alertar("La contraseña debe tener mínimo 8 caracteres, mayúscula, minúscula, número y símbolo.");
      if (!PERMISOS[rol.value]) return alertar("Rol inválido.");
      db.usuarios.push(await crearUsuario(u, pass.value, rol.value)); guardar(); render();
    } },
      h("label", {}, "Usuario", usuario), h("label", {}, "Contraseña", pass), h("label", {}, "Rol", rol),
      h("button", { class: "btn primary", type: "submit" }, "Crear usuario")),
    h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Usuario"), h("th", {}, "Rol"), h("th", {}, "Contraseña"), h("th", {}, "Acciones"))),
      h("tbody", {}, db.usuarios.map((u) => h("tr", {},
        h("td", {}, u.usuario), h("td", {}, u.rol),
        h("td", { class: "muted" }, "Hash SHA-256 con sal"),
        h("td", {}, u.id === s.userId ? h("span", { class: "muted" }, "(tú)") :
          h("button", { class: "btn small danger", onclick: () => {
            if (confirm(`¿Eliminar al usuario ${u.usuario}?`)) { db.usuarios = db.usuarios.filter((x) => x.id !== u.id); guardar(); render(); }
          } }, "Eliminar")))))));
}

function alertar(m) { alert(m); }

/* ---------- inicio ---------- */
document.addEventListener("DOMContentLoaded", async () => {
  await cargarDB();
  $("login-form").addEventListener("submit", login);
  $("logout").addEventListener("click", logout);
  ["click", "keydown"].forEach((ev) => document.addEventListener(ev, renovarSesion));
  setInterval(() => { if (!getSesion() && !$("app-view").classList.contains("hidden")) render(); }, 30000);
  render();
});
