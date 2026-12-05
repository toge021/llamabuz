"use strict";

/**
 * LlamaBuzz — Backend v2
 * Architecture centrée sur le compte utilisateur (Google OAuth uniquement).
 * Toute la configuration vit dans settings.js (aucun .env).
 */

const express          = require("express");
const { createClient } = require("@supabase/supabase-js");
const axios            = require("axios");
const cors             = require("cors");
const helmet           = require("helmet");
const morgan           = require("morgan");
const rateLimit        = require("express-rate-limit");
const { v4: uuidv4 }   = require("uuid");
const multer           = require("multer");
const FormData         = require("form-data");
const crypto           = require("crypto");
const http             = require("http");
const { Server }       = require("socket.io");
const S                = require("./settings");

const MF            = S.payments.moneyFusion;
const ROLE_USER     = "voter";
const ROLE_ADMIN    = "admin";
const ROLE_SUPER    = "superadmin";
const PERMISSIONS   = S.admin.permissions;
const UUID_RE       = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SUPER_EMAILS  = S.admin.superAdminEmails.map(e => String(e).toLowerCase());
const COOKIE_NAME   = S.session.cookieName;
const SESSION_TTL_MS = S.session.ttlDays * 86400000;
const PAYMENTS_WEBHOOK_URL = `${S.server.baseUrl}${MF.webhookPath}`;

// =====================================================
//  VALIDATION DE LA CONFIGURATION
// =====================================================
(function validateSettings() {
  const missing = [];
  if (!S.supabase.url)                                  missing.push("supabase.url");
  if (!S.supabase.serviceKey)                           missing.push("supabase.serviceKey");
  if (!S.google.clientId)                               missing.push("google.clientId");
  if (!S.session.secret || S.session.secret.length < 32) missing.push("session.secret (32 caractères min.)");
  if (!MF.payUrl)                                       missing.push("payments.moneyFusion.payUrl");
  if (!S.cors.allowedOrigins.length)                    missing.push("cors.allowedOrigins");
  if (missing.length) {
    console.error(`❌  Configuration invalide dans settings.js : ${missing.join(", ")}`);
    process.exit(1);
  }
  if (!SUPER_EMAILS.length || SUPER_EMAILS.some(e => e.startsWith("remplacez"))) {
    console.warn("⚠️  admin.superAdminEmails n'est pas renseigné dans settings.js — aucun superadministrateur actif.");
  }
  if (!S.uploads.imgbbApiKey) console.warn("⚠️  uploads.imgbbApiKey absent — upload de photos désactivé.");
  try {
    const p = JSON.parse(Buffer.from(String(S.supabase.serviceKey).split(".")[1] || "", "base64url").toString("utf8"));
    if (p.role && p.role !== "service_role") {
      console.error(`❌  supabase.serviceKey a le rôle "${p.role}" : une clé "service_role" est indispensable (RLS activé).`);
    }
  } catch (_) { /* clé non-JWT (nouveau format) : ignorée */ }
})();

const supabase = createClient(S.supabase.url, S.supabase.serviceKey, {
  auth: { persistSession: false, autoRefreshToken: false }
});

// =====================================================
//  UTILITAIRES
// =====================================================
class HttpError extends Error {
  constructor(status, message, extra = {}) { super(message); this.status = status; this.extra = extra; }
}

const ok   = (res, data = {}, code = 200) => res.status(code).json({ success: true, ...data });
const fail = (res, message = "Erreur interne", code = 400, extra = {}) =>
  res.status(code).json({ success: false, message, ...extra });

function handleError(err, req, res) {
  if (res.headersSent) return;
  if (err instanceof HttpError) return fail(res, err.message, err.status, err.extra);
  const ref = crypto.randomBytes(4).toString("hex");
  console.error(`🔴 [${ref}] ${req.method} ${req.originalUrl} :`, err && err.message ? err.message : err);
  return fail(res, "Erreur interne du serveur.", 500, { reference: ref });
}
const wrap = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(err => handleError(err, req, res));

const must = ({ data, error }) => { if (error) throw error; return data; };

const sha256            = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const hashSessionToken  = (t) => crypto.createHmac("sha256", S.session.secret).update(String(t)).digest("hex");
const nowIso            = () => new Date().toISOString();
const sum               = (arr, f) => (arr || []).reduce((s, x) => s + (Number(f(x)) || 0), 0);

const isUuid   = (v) => typeof v === "string" && UUID_RE.test(v);
function needUuid(v, name = "identifiant") {
  if (!isUuid(v)) throw new HttpError(400, `${name} invalide.`);
  return v;
}
function cleanText(v, { min = 0, max = 255, required = false, name = "champ" } = {}) {
  if (v === undefined || v === null || v === "") {
    if (required) throw new HttpError(400, `${name} requis.`);
    return null;
  }
  if (typeof v !== "string") throw new HttpError(400, `${name} invalide.`);
  const t = v.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  if (!t) {
    if (required) throw new HttpError(400, `${name} requis.`);
    return null;
  }
  if (t.length < min || t.length > max) {
    throw new HttpError(400, `${name} doit contenir entre ${min} et ${max} caractères.`);
  }
  return t;
}
function cleanInt(v, { min = 0, max = Number.MAX_SAFE_INTEGER, name = "valeur", required = true } = {}) {
  if ((v === undefined || v === null || v === "") && !required) return null;
  const n = typeof v === "number" ? v : Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(400, `${name} invalide (${min}–${max}).`);
  return n;
}
function cleanNumber(v, { min = 0, max = 1e12, name = "valeur" } = {}) {
  const n = typeof v === "number" ? v : Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw new HttpError(400, `${name} invalide.`);
  return n;
}
function cleanDate(v, name = "date") {
  const d = new Date(v);
  if (!v || isNaN(d.getTime())) throw new HttpError(400, `${name} invalide.`);
  return d.toISOString();
}
const cleanSearch = (s) => String(s || "").replace(/[^\p{L}\p{N} @._-]/gu, "").trim().slice(0, 60);
const escapeLike  = (s) => String(s).replace(/[\\%_]/g, "\\$&");
const isValidEmail = (e) => typeof e === "string" && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const normalizePhone = (p) => String(p || "").replace(/[\s\-().]/g, "").replace(/^\+/, "").replace(/^00/, "");
const isValidPhone   = (p) => /^[0-9]{8,15}$/.test(normalizePhone(p));
const pickEnum = (v, list, name) => {
  if (!list.includes(v)) throw new HttpError(400, `${name} invalide (${list.join(", ")}).`);
  return v;
};

function slugify(text) {
  return String(text).toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "")
    .replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "").slice(0, 60) || "profil";
}
async function uniqueSlug(table, base) {
  const root = slugify(base);
  for (let i = 0; i < 6; i++) {
    const cand = i === 0 ? root : `${root}-${crypto.randomBytes(3).toString("hex")}`;
    const { data } = await supabase.from(table).select("id").eq("slug", cand).maybeSingle();
    if (!data) return cand;
  }
  return `${root}-${Date.now()}`;
}

function clientIP(req) {
  return String(req.ip || req.socket?.remoteAddress || "unknown").replace(/^::ffff:/, "");
}

function paginate(page = 1, limit = S.pagination.defaultLimit) {
  const p = Math.max(1, parseInt(page, 10) || 1);
  const l = Math.min(S.pagination.maxLimit, Math.max(1, parseInt(limit, 10) || S.pagination.defaultLimit));
  return { offset: (p - 1) * l, limit: l, page: p };
}

function detectNetwork(phone) {
  const clean = normalizePhone(phone);
  const local = clean.startsWith("241") ? clean.slice(3) : clean;
  if (/^(074|077|076|075|066|065)/.test(local)) return "airtel";
  if (/^(060|061|062|063|064|068|069)/.test(local)) return "moov";
  if (/^07/.test(local)) return "airtel";
  if (/^06/.test(local)) return "moov";
  return null;
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (!k) continue;
    try { out[k] = decodeURIComponent(part.slice(i + 1).trim()); } catch (_) { /* ignoré */ }
  }
  return out;
}
function safeOrigin(url) { try { return new URL(url).origin; } catch (_) { return null; } }

function deviceLabel(ua = "") {
  const os = /Windows/i.test(ua) ? "Windows" : /Android/i.test(ua) ? "Android"
    : /iPhone|iPad|iOS/i.test(ua) ? "iOS" : /Mac OS X|Macintosh/i.test(ua) ? "macOS"
    : /Linux/i.test(ua) ? "Linux" : "Appareil inconnu";
  const br = /Edg\//.test(ua) ? "Edge" : /OPR\/|Opera/.test(ua) ? "Opera" : /Chrome\//.test(ua) ? "Chrome"
    : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "Navigateur";
  return `${br} sur ${os}`;
}

function redact(o, depth = 0) {
  if (!o || typeof o !== "object" || depth > 3) return o;
  const out = Array.isArray(o) ? [] : {};
  for (const [k, v] of Object.entries(o)) {
    out[k] = /token|secret|password|key|cookie/i.test(k) ? "[masqué]" : redact(v, depth + 1);
  }
  return out;
}
function boundedJson(o) {
  try {
    const r = redact(o);
    return JSON.stringify(r).length > 4000 ? { truncated: true } : r;
  } catch (_) { return {}; }
}

function csvCell(v) {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

// Champs exposés
const CANDIDATE_PUBLIC = "id, nom, pseudo, slug, photo_url, bio, reseaux, statut, total_votes, contest_id, created_at";
const CANDIDATE_OWNER  = `${CANDIDATE_PUBLIC}, phone, rejection_reason, suspension_reason, user_id`;
const TOMBOLA_PUBLIC   = "id, titre, description, date_debut, date_fin, prix_ticket, max_gagnants, max_tickets_par_user, statut, reglement, tirage_effectue, created_at";
const USER_ADMIN_FIELDS = "id, nom, prenom, email, avatar_url, slug, role, permissions, statut, ban_reason, banned_at, suspension_until, suspension_reason, mm_phone, mm_network, last_login_at, created_at";

// =====================================================
//  EXPRESS + SOCKET.IO (instances)
// =====================================================
const app    = express();
const server = http.createServer(app);

const originAllowed = (origin) => (!origin ? S.cors.allowNoOrigin : S.cors.allowedOrigins.includes(origin));

const io = new Server(server, {
  cors: { origin: (origin, cb) => cb(null, originAllowed(origin)), methods: ["GET", "POST"], credentials: true },
  allowRequest: (req, cb) => cb(null, originAllowed(req.headers.origin)),
  maxHttpBufferSize: 1e5
});
const privateIo     = io.of("/user");
const userSupportIo = io.of("/user-support");
const adminIo       = io.of("/admin-support");

// =====================================================
//  JOURNAUX : audit, fraude, notifications, grand livre
// =====================================================
const ctxOf = (req) => ({ user: req.auth?.user || null, session: req.auth?.session || null, ip: clientIP(req) });

async function auditLog(ctx, action, { type = null, id = null, details = {} } = {}) {
  try {
    const { error } = await supabase.from("admin_audit_log").insert({
      admin_id:   ctx.user?.id || null,
      admin_email: ctx.user?.email || null,
      action,
      target_type: type,
      target_id:   id ? String(id) : null,
      details:     boundedJson(details),
      ip_address:  ctx.ip || null,
      session_id:  ctx.session?.id || null
    });
    if (error) console.error("audit :", error.message);
  } catch (e) { console.error("audit :", e.message); }
}

async function logFraud(type, description, ip, user, payload = {}) {
  try {
    await supabase.from("fraud_logs").insert({
      type, description, ip_address: ip,
      voter_email: user?.email || null, user_id: user?.id || null, payload: boundedJson(payload)
    });
  } catch (_) { /* non-bloquant */ }
}

async function notify(userId, type, title, body, data = {}) {
  if (!userId) return;
  try {
    const { data: row, error } = await supabase.from("notifications")
      .insert({ user_id: userId, type, title, body, data })
      .select("id, type, title, body, data, created_at, read_at").single();
    if (error) throw error;
    privateIo.to(`user:${userId}`).emit("notification:new", row);
  } catch (e) { console.error("notify :", e.message); }
}

async function ledger(entry) {
  try {
    const { error } = await supabase.from("financial_ledger").insert({ currency: S.payments.currency, ...entry });
    if (error && error.code !== "23505") console.error("ledger :", error.message);
  } catch (e) { console.error("ledger :", e.message); }
}

// =====================================================
//  BANNISSEMENT IP (cache mémoire)
// =====================================================
const ipBans = new Map();
async function refreshIpBans() {
  try {
    const { data, error } = await supabase.from("ip_bans").select("ip_address, reason").eq("active", true);
    if (error) throw error;
    ipBans.clear();
    (data || []).forEach(b => ipBans.set(b.ip_address, b.reason || ""));
  } catch (e) { console.error("ipBans :", e.message); }
}

// =====================================================
//  COMPTES : rôles, permissions, sessions
// =====================================================
function effectiveRole(user) {
  if (user.google_id && user.email && SUPER_EMAILS.includes(String(user.email).toLowerCase())) return ROLE_SUPER;
  if (user.google_id && user.role === ROLE_ADMIN) return ROLE_ADMIN;
  return ROLE_USER;
}
function effectivePermissions(role, user) {
  if (role === ROLE_SUPER) return [...PERMISSIONS];
  if (role === ROLE_ADMIN) return (Array.isArray(user.permissions) ? user.permissions : []).filter(p => PERMISSIONS.includes(p));
  return [];
}
const isAdminRole = (role) => role === ROLE_ADMIN || role === ROLE_SUPER;

function selfView(user) {
  const role = effectiveRole(user);
  return {
    id: user.id, nom: user.nom, prenom: user.prenom || null, email: user.email,
    avatar_url: user.avatar_url || null, slug: user.slug, role,
    permissions: effectivePermissions(role, user), statut: user.statut,
    ville: user.ville || null, pays: user.pays || null, date_naissance: user.date_naissance || null, bio: user.bio || null,
    mobile_money: { phone: user.mm_phone || null, network: user.mm_network || null, updated_at: user.mm_phone_updated_at || null },
    created_at: user.created_at, last_login_at: user.last_login_at || null
  };
}
const publicView = (u) => ({ id: u.id, nom: u.nom, avatar_url: u.avatar_url || null, slug: u.slug, created_at: u.created_at });

/** Vérifie le statut du compte (ban / suspension). Lève automatiquement une suspension expirée. */
async function enforceAccountStatus(user) {
  if (user.statut === "banned") return { user, blocked: "Votre compte a été banni de la plateforme." };
  if (user.statut === "suspended") {
    if (user.suspension_until && new Date(user.suspension_until) > new Date()) {
      return { user, blocked: `Votre compte est suspendu jusqu'au ${new Date(user.suspension_until).toLocaleDateString("fr-FR")}.` };
    }
    const { data } = await supabase.from("users")
      .update({ statut: "active", suspension_until: null, suspension_reason: null })
      .eq("id", user.id).select("*").maybeSingle();
    user = data || { ...user, statut: "active", suspension_until: null };
  }
  return { user, blocked: null };
}

async function revokeUserSessions(userId, reason, { exceptId = null, onlyId = null } = {}) {
  let q = supabase.from("user_sessions").select("id").eq("user_id", userId).is("revoked_at", null);
  if (exceptId) q = q.neq("id", exceptId);
  if (onlyId)   q = q.eq("id", onlyId);
  const rows = must(await q);
  if (!rows.length) return 0;
  const ids = rows.map(r => r.id);
  const { error } = await supabase.from("user_sessions")
    .update({ revoked_at: nowIso(), revoked_reason: reason }).in("id", ids);
  if (error) throw error;
  ids.forEach(id => [privateIo, userSupportIo, adminIo].forEach(ns => ns.in(`session:${id}`).disconnectSockets(true)));
  return ids.length;
}

/** Résout un jeton de session en {user, session, role, permissions} ou null. */
async function resolveSessionToken(token) {
  if (!token || typeof token !== "string" || token.length > 200) return null;
  const { data: row, error } = await supabase.from("user_sessions")
    .select("id, user_id, expires_at, revoked_at, last_seen_at, device_label, users(*)")
    .eq("token_hash", hashSessionToken(token)).maybeSingle();
  if (error) throw error;
  if (!row || row.revoked_at || !row.users) return null;
  if (new Date(row.expires_at) <= new Date()) return null;

  const { user, blocked } = await enforceAccountStatus(row.users);
  if (blocked) {
    await revokeUserSessions(user.id, "account_blocked").catch(() => {});
    return null;
  }

  if (Date.now() - new Date(row.last_seen_at).getTime() > S.session.touchIntervalSeconds * 1000) {
    supabase.from("user_sessions")
      .update({ last_seen_at: nowIso(), expires_at: new Date(Date.now() + SESSION_TTL_MS).toISOString() })
      .eq("id", row.id).then(() => {}, () => {});
  }

  const role = effectiveRole(user);
  return {
    user, role, permissions: effectivePermissions(role, user),
    session: { id: row.id, device_label: row.device_label }
  };
}

async function createSession(user, req) {
  const token = crypto.randomBytes(32).toString("base64url");
  const ua = String(req.headers["user-agent"] || "").slice(0, 400);
  const { data: session, error } = await supabase.from("user_sessions").insert({
    user_id: user.id, token_hash: hashSessionToken(token),
    device_label: deviceLabel(ua), user_agent: ua, ip_address: clientIP(req),
    expires_at: new Date(Date.now() + SESSION_TTL_MS).toISOString()
  }).select("id").single();
  if (error) throw error;

  // Limite de sessions actives : révoque les plus anciennes
  const active = must(await supabase.from("user_sessions").select("id")
    .eq("user_id", user.id).is("revoked_at", null).order("created_at", { ascending: false }));
  for (const old of active.slice(S.session.maxActivePerUser)) {
    await revokeUserSessions(user.id, "session_limit", { onlyId: old.id }).catch(() => {});
  }
  return { token, sessionId: session.id };
}

const cookieOptions = () => ({
  httpOnly: true, secure: S.session.secure, sameSite: S.session.sameSite, path: "/",
  ...(S.session.domain ? { domain: S.session.domain } : {})
});
const setSessionCookie   = (res, token) => res.cookie(COOKIE_NAME, token, { ...cookieOptions(), maxAge: SESSION_TTL_MS });
const clearSessionCookie = (res) => res.clearCookie(COOKIE_NAME, cookieOptions());

/** Vérifie un jeton d'identité Google. */
async function verifyGoogleIdToken(idToken) {
  if (typeof idToken !== "string" || idToken.length < 20 || idToken.length > 4096) {
    throw new HttpError(400, "Jeton Google manquant ou invalide.");
  }
  let payload;
  try {
    const r = await axios.get(S.google.tokenInfoUrl, { params: { id_token: idToken }, timeout: S.google.timeoutMs });
    payload = r.data;
  } catch (e) {
    if (e.response && e.response.status === 400) throw new HttpError(401, "Jeton Google invalide ou expiré.");
    console.error("Google tokeninfo :", e.message);
    throw new HttpError(502, "Service Google indisponible, réessayez.");
  }
  if (!payload || !payload.sub || !payload.email)       throw new HttpError(401, "Jeton Google invalide.");
  if (payload.aud !== S.google.clientId)                throw new HttpError(401, "Jeton Google destiné à une autre application.");
  if (!S.google.issuers.includes(payload.iss))          throw new HttpError(401, "Émetteur du jeton Google invalide.");
  if (Number(payload.exp) * 1000 < Date.now())          throw new HttpError(401, "Jeton Google expiré.");
  if (!(payload.email_verified === true || payload.email_verified === "true")) {
    throw new HttpError(401, "Adresse e-mail Google non vérifiée.");
  }
  return {
    googleId: String(payload.sub),
    email:    String(payload.email).toLowerCase(),
    name:     String(payload.name || payload.email.split("@")[0]).slice(0, S.profile.nameMax),
    picture:  payload.picture || null,
    iat:      Number(payload.iat) || 0
  };
}

// =====================================================
//  MIDDLEWARES D'AUTHENTIFICATION / PERMISSIONS
// =====================================================
const authenticate = wrap(async (req, res, next) => {
  req.auth = null;
  const token = parseCookies(req.headers.cookie)[COOKIE_NAME];
  if (token) {
    const resolved = await resolveSessionToken(token);
    if (resolved) req.auth = resolved;
    else clearSessionCookie(res);
  }
  next();
});

function requireAuth(req, res, next) {
  if (!req.auth) return fail(res, "Authentification requise.", 401, { code: "auth_required" });
  next();
}
function requireAdminRole(req, res, next) {
  if (!req.auth || !isAdminRole(req.auth.role)) return fail(res, "Accès réservé aux administrateurs.", 403);
  next();
}
const requirePermission = (perm) => (req, res, next) => {
  if (!req.auth || !isAdminRole(req.auth.role)) return fail(res, "Accès réservé aux administrateurs.", 403);
  if (perm && !req.auth.permissions.includes(perm)) return fail(res, "Permission insuffisante.", 403, { required: perm });
  next();
};
function requireSuperAdmin(req, res, next) {
  if (!req.auth || req.auth.role !== ROLE_SUPER) return fail(res, "Réservé au superadministrateur.", 403);
  next();
}

/** Contrôle d'origine (anti-CSRF) pour toute requête modifiante portant un cookie de session. */
function csrfGuard(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  if (!parseCookies(req.headers.cookie)[COOKIE_NAME]) return next();
  const origin = req.headers.origin || (req.headers.referer ? safeOrigin(req.headers.referer) : null);
  if (!origin || !S.cors.allowedOrigins.includes(origin)) return fail(res, "Origine non autorisée.", 403);
  next();
}

/** Garde-fous sur les sanctions : jamais le superadmin, jamais soi-même, admins réservés au superadmin. */
function assertCanModerate(actor, target) {
  const targetRole = effectiveRole(target);
  if (targetRole === ROLE_SUPER) throw new HttpError(403, "Le superadministrateur est protégé.");
  if (actor.user.id === target.id) throw new HttpError(400, "Action impossible sur votre propre compte.");
  if (targetRole === ROLE_ADMIN && actor.role !== ROLE_SUPER) {
    throw new HttpError(403, "Seul le superadministrateur peut agir sur un administrateur.");
  }
}

// =====================================================
//  LIMITEURS
// =====================================================
const makeLimiter = (cfg, message, perUser = false) => rateLimit({
  windowMs: cfg.windowMs, max: cfg.max, standardHeaders: true, legacyHeaders: false,
  message: { success: false, message },
  keyGenerator: perUser
    ? (req) => (req.auth ? `u:${req.auth.user.id}` : `ip:${clientIP(req)}`)
    : (req) => `ip:${clientIP(req)}`
});
const generalLimiter    = makeLimiter(S.rateLimits.general,    "Trop de requêtes. Réessayez plus tard.");
const authLimiter       = makeLimiter(S.rateLimits.auth,       "Trop de tentatives de connexion. Réessayez plus tard.");
const voteLimiter       = makeLimiter(S.rateLimits.vote,       "Trop de tentatives de vote. Patientez quelques minutes.", true);
const candidateLimiter  = makeLimiter(S.rateLimits.candidate,  "Trop d'inscriptions. Réessayez plus tard.", true);
const adminLimiter      = makeLimiter(S.rateLimits.admin,      "Trop de requêtes admin.", true);
const chatLimiter       = makeLimiter(S.rateLimits.chat,       "Trop de messages. Patientez une minute.", true);
const uploadLimiter     = makeLimiter(S.rateLimits.upload,     "Trop d'envois de fichiers. Patientez.", true);
const withdrawalLimiter = makeLimiter(S.rateLimits.withdrawal, "Trop de demandes de retrait. Réessayez plus tard.", true);
const paymentLimiter    = makeLimiter(S.rateLimits.payment,    "Trop de requêtes de paiement. Patientez.", true);

function socketAllow(socket) {
  const { windowMs, max } = S.rateLimits.socketMessage;
  const now = Date.now();
  const st = socket.data.rl || (socket.data.rl = { start: now, count: 0 });
  if (now - st.start > windowMs) { st.start = now; st.count = 0; }
  return ++st.count <= max;
}

// =====================================================
//  UPLOADS (ImgBB) — validation par signature binaire
// =====================================================
const uploader = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: S.uploads.maxFileSizeBytes, files: S.uploads.maxFiles, fields: 40, fieldSize: 200 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (!S.uploads.allowedMimeTypes.includes(file.mimetype)) {
      return cb(new Error("Seuls les fichiers image sont acceptés (jpg, png, webp, gif)."));
    }
    cb(null, true);
  }
});

function detectImageType(buf) {
  if (!buf || buf.length < 12) return null;
  if (buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) return "image/jpeg";
  if (buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))) return "image/png";
  if (buf.subarray(0, 4).toString("ascii") === "RIFF" && buf.subarray(8, 12).toString("ascii") === "WEBP") return "image/webp";
  if (["GIF87a", "GIF89a"].includes(buf.subarray(0, 6).toString("ascii"))) return "image/gif";
  return null;
}

async function uploadPhotoToHost(file) {
  if (!file) throw new HttpError(400, "Aucun fichier reçu.");
  if (!S.uploads.imgbbApiKey) throw new HttpError(503, "Service d'hébergement de photos non configuré.");
  const type = detectImageType(file.buffer);
  if (!type || !S.uploads.allowedMimeTypes.includes(type)) {
    throw new HttpError(400, "Fichier image invalide ou corrompu.");
  }
  const form = new FormData();
  form.append("key", S.uploads.imgbbApiKey);
  form.append("image", file.buffer.toString("base64"));
  form.append("name", uuidv4());
  try {
    const r = await axios.post(S.uploads.imgbbApiUrl, form, {
      headers: form.getHeaders(), maxBodyLength: S.uploads.maxFileSizeBytes * 2, timeout: S.uploads.timeoutMs
    });
    const url = r.data?.success && r.data?.data?.url;
    if (!url) throw new Error("réponse ImgBB invalide");
    return url;
  } catch (e) {
    console.error("ImgBB :", e.message);
    throw new HttpError(502, "Échec de l'hébergement de la photo.");
  }
}

function multerErrorHandler(res, next) {
  return (err) => {
    if (err instanceof multer.MulterError) {
      if (err.code === "LIMIT_FILE_SIZE") return fail(res, `Fichier trop volumineux (${Math.round(S.uploads.maxFileSizeBytes / 1048576)} Mo max).`, 413);
      return fail(res, "Erreur d'envoi du fichier.", 400);
    }
    if (err) return fail(res, err.message || "Échec de l'envoi du fichier.", 400);
    next();
  };
}
const uploadOne  = (field = "photo") => (req, res, next) => uploader.single(field)(req, res, multerErrorHandler(res, next));
const uploadMany = (field, max = S.uploads.maxFiles) => (req, res, next) => uploader.array(field, max)(req, res, multerErrorHandler(res, next));

/** Seule une photo réellement envoyée peut définir photo_url. */
const handlePhotoUpload = wrap(async (req, res, next) => {
  if (req.body) delete req.body.photo_url;
  if (req.file) req.uploadedPhotoUrl = await uploadPhotoToHost(req.file);
  next();
});

// =====================================================
//  MIDDLEWARES GLOBAUX
// =====================================================
app.set("trust proxy", S.server.trustProxy);
app.disable("x-powered-by");
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({
  origin: (origin, cb) => cb(null, originAllowed(origin)),
  credentials: true,
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type"],
  maxAge: 600
}));
app.use(morgan(S.server.nodeEnv === "production" ? "combined" : "dev"));
app.use(express.json({ limit: S.server.jsonLimit }));
app.use(express.urlencoded({ extended: false, limit: S.server.jsonLimit }));
app.use((req, res, next) => {
  if (ipBans.has(clientIP(req))) {
    const reason = ipBans.get(clientIP(req));
    return fail(res, `Accès refusé. Votre adresse IP est bannie${reason ? ` : ${reason}` : ""}.`, 403);
  }
  next();
});
app.use(generalLimiter);
app.use(authenticate);
app.use(csrfGuard);

// =====================================================
//  PAIEMENTS — Money Fusion (vérification côté serveur)
// =====================================================
async function initiatePayment({ amount, phone, name, article, personalInfo, returnUrl }) {
  if (!(amount > 0)) throw new HttpError(400, "Montant invalide.");
  const payload = {
    totalPrice: amount,
    article: article && article.length ? article : [{ description: "Paiement", montant: amount }],
    personal_Info: personalInfo || [],
    numeroSend: phone,
    nomclient: name,
    return_url: returnUrl,
    webhook_url: PAYMENTS_WEBHOOK_URL
  };
  let data;
  try {
    const r = await axios.post(MF.payUrl, payload, { headers: { "Content-Type": "application/json" }, timeout: MF.timeoutMs });
    data = r.data;
  } catch (e) {
    console.error("MoneyFusion init :", e.message);
    throw new HttpError(502, "Le service de paiement est indisponible. Réessayez.");
  }
  let urlOk = false;
  try { urlOk = new URL(String(data?.url)).protocol === "https:"; } catch (_) { /* invalide */ }
  if (!data || data.statut !== true || !data.token || !urlOk) {
    console.error("MoneyFusion init refusé :", data && data.message);
    throw new HttpError(502, "Le service de paiement a refusé la demande.");
  }
  return { token: String(data.token), paymentUrl: String(data.url) };
}

/** Normalise les statuts / événements Money Fusion → completed | failed | cancelled | pending | unknown. */
function mapProviderStatus(raw) {
  const s = String(raw || "").toLowerCase().trim();
  if (!s) return "pending";
  if (s === "paid" || s.includes("completed")) return "completed";
  if (s === "failure" || s.includes("fail")) return "failed";
  if (s === "no paid" || s.includes("cancel") || s.includes("annul")) return "cancelled";
  if (s.includes("pending")) return "pending";
  return "unknown";
}

/** Interroge Money Fusion : source de vérité pour tout paiement. */
async function fetchProviderStatus(token) {
  if (!MF.statusUrl) throw new Error("payments.moneyFusion.statusUrl non configuré.");
  const r = await axios.get(`${MF.statusUrl}${encodeURIComponent(token)}`, { timeout: MF.timeoutMs });
  const body = r.data;
  if (!body || body.statut !== true || !body.data) throw new Error("Réponse de vérification Money Fusion invalide.");
  const d = body.data;
  if (d.tokenPay && String(d.tokenPay) !== String(token)) throw new Error("Jeton incohérent dans la vérification.");
  return {
    status: mapProviderStatus(d.statut),
    amount: Number(d.Montant ?? d.montant),
    transactionId: d.numeroTransaction ? String(d.numeroTransaction) : null
  };
}

const PAY_KINDS = {
  vote:    { table: "payments",               rpc: "finalize_vote_payment",    arg: "p_payment_id" },
  tombola: { table: "tombola_participations", rpc: "finalize_tombola_payment", arg: "p_participation_id" }
};

/**
 * Applique un résultat fournisseur VÉRIFIÉ à un paiement. Atomique et idempotent :
 * le crédit passe par une fonction SQL qui verrouille la ligne (aucun double crédit).
 */
async function settlePayment(kind, record, verified, { forced = false } = {}) {
  const K = PAY_KINDS[kind];
  if (verified.status === "completed") {
    let confirmed = null;
    if (!forced) {
      if (!Number.isFinite(verified.amount)) throw new Error("Montant non vérifiable.");
      confirmed = Math.abs(verified.amount - Number(record.montant)) <= MF.amountToleranceFcfa
        ? Number(record.montant) : verified.amount;
    }
    const { data, error } = await supabase.rpc(K.rpc, {
      [K.arg]: record.id, p_confirmed_amount: confirmed, p_provider_tx: verified.transactionId
    });
    if (error) throw error;
    const result = data || {};
    if (result.ok && !result.already) {
      if (kind === "vote") {
        await notify(record.user_id, "vote_confirmed", "Votes confirmés",
          `Vos ${record.quantite_votes} vote(s) ont bien été enregistrés.`, { payment_id: record.id });
      } else {
        await notify(record.user_id, "tickets_confirmed", "Tickets confirmés",
          `Vos ${record.quantite_tickets} ticket(s) de tombola sont validés.`, { participation_id: record.id });
      }
    } else if (!result.ok && result.review) {
      await logFraud("PAYMENT_REVIEW_REQUIRED", `${kind} ${record.id} : ${result.error}`, record.ip_address || null,
        { id: record.user_id }, { record: record.id, result });
      await notify(record.user_id, "payment_review", "Paiement en cours d'examen",
        "Votre paiement a bien été reçu mais n'a pu être appliqué automatiquement. Contactez le support.",
        { [kind === "vote" ? "payment_id" : "participation_id"]: record.id });
    }
    return result;
  }

  if (verified.status === "failed" || verified.status === "cancelled") {
    const upd = { statut: verified.status, updated_at: nowIso() };
    if (kind === "vote") upd.payment_raw_status = verified.status;
    const { data } = await supabase.from(K.table).update(upd)
      .eq("id", record.id).eq("statut", "pending").select("id").maybeSingle();
    if (data) {
      await notify(record.user_id, "payment_failed", verified.status === "cancelled" ? "Paiement annulé" : "Paiement échoué",
        "Votre paiement n'a pas abouti. Aucun montant n'a été crédité.", { record_id: record.id, kind });
    }
    return { ok: true, status: verified.status };
  }
  return { ok: true, status: "pending" };
}

function extractPersonalInfo(body) {
  const raw = body.personal_Info || body.personal_info || body.personalInfo || null;
  const list = Array.isArray(raw) ? raw : (raw ? [raw] : []);
  let paymentId = null, participationId = null;
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    if (item.payment_id && !paymentId) paymentId = String(item.payment_id);
    if (item.participation_id && !participationId) participationId = String(item.participation_id);
  }
  return { paymentId, participationId };
}

/**
 * Webhook Money Fusion UNIQUE (votes + tombola).
 * Protections : identification par jeton serveur, recoupement du personal_Info,
 * vérification directe auprès du fournisseur, anti-rejeu (payment_events), idempotence SQL.
 */
async function paymentsWebhookHandler(req, res) {
  const reply = (extra = {}) => res.status(200).json({ received: true, ...extra });
  try {
    const ip = clientIP(req);
    if (MF.allowedWebhookIps.length && !MF.allowedWebhookIps.includes(ip)) {
      await logFraud("WEBHOOK_IP_REJECTED", `Webhook refusé depuis ${ip}`, ip, null, req.body || {});
      return res.status(403).json({ received: false });
    }
    const body  = req.body && typeof req.body === "object" ? req.body : {};
    const token = typeof body.tokenPay === "string" ? body.tokenPay.slice(0, 200) : null;
    const event = typeof body.event === "string" ? body.event.slice(0, 100) : null;
    if (!token) return reply({ ignored: true });

    // Anti-rejeu
    const eventKey = sha256([token, event || "", body.numeroTransaction || "", body.Montant || ""].join("|"));
    const { data: prev } = await supabase.from("payment_events").select("id, outcome").eq("event_key", eventKey).maybeSingle();
    if (prev && !["error", "unverified"].includes(prev.outcome)) return reply({ ignored: true, reason: "replay" });
    if (!prev) {
      const { error: insErr } = await supabase.from("payment_events").insert({
        event_key: eventKey, provider_reference: token, event, payload: boundedJson(body)
      });
      if (insErr) {
        if (insErr.code === "23505") return reply({ ignored: true, reason: "replay" });
        throw insErr;
      }
    }
    const finish = (outcome, kind, record) => supabase.from("payment_events").update({
      outcome, record_type: kind || null, record_id: record?.id || null, processed_at: nowIso()
    }).eq("event_key", eventKey).then(() => {}, () => {});

    // Identification par le jeton conservé côté serveur
    let kind = "vote";
    let record = must(await supabase.from("payments").select("*").eq("payment_reference", token).maybeSingle());
    if (!record) {
      kind = "tombola";
      record = must(await supabase.from("tombola_participations").select("*").eq("payment_reference", token).maybeSingle());
    }
    if (!record) { await finish("unknown_token"); return reply({ ignored: true }); }

    const { paymentId, participationId } = extractPersonalInfo(body);
    const claimed = kind === "vote" ? paymentId : participationId;
    if (claimed && claimed !== record.id) {
      await logFraud("WEBHOOK_MISMATCH", `Identifiant incohérent pour ${kind} ${record.id}`, ip, { id: record.user_id }, body);
      await finish("mismatch", kind, record);
      return reply({ ignored: true });
    }

    // Vérification côté serveur (source de vérité)
    let verified;
    if (MF.requireServerVerification) {
      try { verified = await fetchProviderStatus(token); }
      catch (e) {
        console.error("Vérification Money Fusion :", e.message);
        await finish("unverified", kind, record);
        return reply({ pending_verification: true });
      }
    } else {
      verified = { status: mapProviderStatus(event), amount: Number(body.Montant), transactionId: body.numeroTransaction ? String(body.numeroTransaction) : null };
    }

    const result = await settlePayment(kind, record, verified);
    await finish(result.ok === false ? "rejected" : (result.already ? "ignored" : "applied"), kind, record);
    return reply({ type: kind, status: verified.status });
  } catch (err) {
    console.error("🔴 Webhook paiement :", err.message);
    return reply({ error: true });
  }
}

const lastSync = new Map();
/** Resynchronise un paiement en attente avec le fournisseur (consultation par son propriétaire). */
async function resyncIfPending(kind, record) {
  if (!record || record.statut !== "pending" || !record.payment_reference) return record;
  const last = lastSync.get(record.id) || 0;
  if (Date.now() - last < 8000) return record;
  lastSync.set(record.id, Date.now());
  try {
    const verified = await fetchProviderStatus(record.payment_reference);
    await settlePayment(kind, record, verified);
    const { data } = await supabase.from(PAY_KINDS[kind].table).select("*").eq("id", record.id).maybeSingle();
    return data || record;
  } catch (e) {
    console.warn("Resync paiement :", e.message);
    return record;
  }
}

// =====================================================
//  RÉCONCILIATION AUTOMATIQUE
// =====================================================
let reconciling = false;
async function runReconciliation() {
  if (reconciling) return { skipped: true };
  reconciling = true;
  const R = S.payments.reconciliation;
  const summary = { checked: 0, settled: 0, expired: 0, orphaned: 0, ledger: null, errors: 0 };
  try {
    const minCut    = new Date(Date.now() - R.minAgeMinutes * 60000).toISOString();
    const maxCut    = new Date(Date.now() - R.maxAgeHours * 3600000).toISOString();
    const orphanCut = new Date(Date.now() - R.orphanMinutes * 60000).toISOString();

    for (const kind of Object.keys(PAY_KINDS)) {
      const table = PAY_KINDS[kind].table;

      // Paiements créés mais dont l'initiation n'a jamais abouti
      const { data: orphans } = await supabase.from(table).update({ statut: "failed", updated_at: nowIso() })
        .eq("statut", "pending").is("payment_reference", null).lt("created_at", orphanCut).select("id");
      summary.orphaned += (orphans || []).length;

      const { data: pending } = await supabase.from(table).select("*")
        .eq("statut", "pending").not("payment_reference", "is", null).lt("created_at", minCut)
        .order("created_at", { ascending: true }).limit(R.batchSize);

      for (const rec of (pending || [])) {
        summary.checked++;
        try {
          const verified = await fetchProviderStatus(rec.payment_reference);
          const result = await settlePayment(kind, rec, verified);
          if (verified.status === "completed" && result.ok) summary.settled++;
          if (verified.status === "pending" && rec.created_at < maxCut) {
            const upd = { statut: "failed", updated_at: nowIso() };
            if (kind === "vote") upd.payment_raw_status = "expired";
            await supabase.from(table).update(upd).eq("id", rec.id).eq("statut", "pending");
            summary.expired++;
          }
        } catch (e) { summary.errors++; console.warn("Réconciliation :", e.message); }
      }
    }

    const { data: led, error: ledErr } = await supabase.rpc("reconcile_financials");
    if (ledErr) { summary.errors++; console.error("reconcile_financials :", ledErr.message); } else summary.ledger = led;

    for (const [id, ts] of lastSync) if (Date.now() - ts > 120000) lastSync.delete(id);
    for (const [h, exp] of usedReauth) if (exp < Date.now()) usedReauth.delete(h);
  } finally { reconciling = false; }
  return summary;
}

// =====================================================
//  RÉCOMPENSES — calcul uniquement, aucun versement auto
// =====================================================
async function calculateContestRewards(contestId) {
  const contest = must(await supabase.from("contests").select("*").eq("id", contestId).maybeSingle());
  if (!contest) throw new HttpError(404, "Concours introuvable.");
  if (contest.statut !== "finished") throw new HttpError(400, "Le concours doit être terminé pour calculer les récompenses.");

  const payments = must(await supabase.from("payments").select("montant, montant_confirme")
    .eq("contest_id", contestId).eq("statut", "completed"));
  const totalRevenue = sum(payments, p => p.montant_confirme ?? p.montant);
  if (totalRevenue <= 0) throw new HttpError(400, "Aucun revenu à répartir.");

  const top = must(await supabase.from("candidates")
    .select("id, nom, pseudo, phone, total_votes, user_id")
    .eq("contest_id", contestId).eq("statut", "validated")
    .order("total_votes", { ascending: false }).limit(3));
  if (!top.length) throw new HttpError(400, "Aucun candidat classé.");

  const split = S.contests.defaultRewardSplit;
  const pct = [contest.reward_1st ?? split[0], contest.reward_2nd ?? split[1], contest.reward_3rd ?? split[2]].map(Number);
  const rewards = top.map((c, i) => ({
    rank: i + 1, candidate_id: c.id, user_id: c.user_id, nom: c.nom, pseudo: c.pseudo, phone: c.phone,
    percentage: pct[i] || 0, amount: Math.floor((totalRevenue * (pct[i] || 0)) / 100), total_votes: c.total_votes
  }));
  return { totalRevenue, rewards, contestId };
}

async function getClaimableRewardAmount(contestId, candidateId) {
  const { rewards } = await calculateContestRewards(contestId);
  const reward = rewards.find(r => r.candidate_id === candidateId);
  if (!reward) return { reward: 0, requested: 0, available: 0 };
  const existing = must(await supabase.from("withdrawal_requests").select("amount")
    .eq("contest_id", contestId).eq("candidate_id", candidateId).in("statut", ["pending", "approved", "paid"]));
  const requested = sum(existing, w => w.amount);
  return { reward: reward.amount, requested, available: Math.max(0, reward.amount - requested) };
}

// =====================================================
//  SUPPORT — messages & Socket.IO sécurisé
// =====================================================
async function postSupportMessage({ conversationId, senderType, senderId, content, imageUrl = null }) {
  const msg = must(await supabase.from("support_messages").insert({
    conversation_id: conversationId, sender_type: senderType, sender_id: senderId,
    content: content || null, message_type: imageUrl ? "image" : "text", image_url: imageUrl
  }).select("id, conversation_id, sender_type, content, message_type, image_url, created_at").single());

  const upd = { last_message_at: nowIso() };
  if (senderType === "admin") upd.statut = "in_progress";
  await supabase.from("support_conversations").update(upd).eq("id", conversationId);

  userSupportIo.to(`conversation:${conversationId}`).emit("message:new", msg);
  adminIo.to(`conversation:${conversationId}`).emit("message:new", msg);
  adminIo.to("admin-room").emit("conversation:updated", { conversation_id: conversationId, last_message: msg });
  return msg;
}

async function setConversationStatus(conversationId, statut, ctx = null) {
  const conv = must(await supabase.from("support_conversations").update({ statut })
    .eq("id", conversationId).select("id, user_id, statut").maybeSingle());
  if (!conv) return null;
  const ev = statut === "closed" ? "conversation:closed" : "conversation:reopened";
  userSupportIo.to(`conversation:${conversationId}`).emit(ev, { conversation_id: conversationId });
  adminIo.to(`conversation:${conversationId}`).emit(ev, { conversation_id: conversationId });
  if (ctx) await auditLog(ctx, statut === "closed" ? "support.conversation.close" : "support.conversation.reopen",
    { type: "support_conversation", id: conversationId });
  return conv;
}

function socketAuth(requiredPermission = null) {
  return async (socket, next) => {
    try {
      if (ipBans.has(String(socket.handshake.address || "").replace(/^::ffff:/, ""))) return next(new Error("forbidden"));
      const token = parseCookies(socket.request.headers.cookie)[COOKIE_NAME];
      const auth = await resolveSessionToken(token);
      if (!auth) return next(new Error("unauthorized"));
      if (requiredPermission && !(isAdminRole(auth.role) && auth.permissions.includes(requiredPermission))) {
        return next(new Error("forbidden"));
      }
      socket.data.auth = auth;
      socket.join(`user:${auth.user.id}`);
      socket.join(`session:${auth.session.id}`);
      next();
    } catch (_) { next(new Error("unauthorized")); }
  };
}
const ack = (cb, payload) => { if (typeof cb === "function") cb(payload); };
const socketMessage = (v) => {
  if (typeof v !== "string") return null;
  const t = v.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  return t && t.length <= S.support.maxMessageLength ? t : null;
};

// Notifications privées de l'utilisateur
privateIo.use(socketAuth(null));
privateIo.on("connection", () => { /* l'adhésion à la room user:<id> est faite dans socketAuth */ });

// Support — côté utilisateur : uniquement ses propres conversations
userSupportIo.use(socketAuth(null));
userSupportIo.on("connection", (socket) => {
  const { user } = socket.data.auth;
  const ownConversation = async (id) => {
    if (!isUuid(id)) return null;
    const { data } = await supabase.from("support_conversations").select("id, statut, user_id")
      .eq("id", id).eq("user_id", user.id).maybeSingle();
    return data;
  };
  const initial = socket.handshake.auth?.conversation_id;
  if (initial) ownConversation(initial).then(c => c && socket.join(`conversation:${c.id}`)).catch(() => {});

  socket.on("user:join_conversation", async (id, cb) => {
    try {
      const c = await ownConversation(id);
      if (!c) return ack(cb, { ok: false });
      socket.join(`conversation:${c.id}`);
      ack(cb, { ok: true });
    } catch (_) { ack(cb, { ok: false }); }
  });

  socket.on("user:send_message", async (data, cb) => {
    try {
      if (!socketAllow(socket)) return ack(cb, { ok: false, error: "rate_limited" });
      const content = socketMessage(data?.content);
      if (!content) return ack(cb, { ok: false, error: "invalid_content" });
      const conv = await ownConversation(data?.conversation_id);
      if (!conv || conv.statut === "closed") return ack(cb, { ok: false, error: "conversation_unavailable" });
      const msg = await postSupportMessage({ conversationId: conv.id, senderType: "user", senderId: user.id, content });
      ack(cb, { ok: true, message: msg });
    } catch (e) { console.error("socket user:send_message :", e.message); ack(cb, { ok: false }); }
  });
});

// Support — côté administrateur (permission support.manage)
adminIo.use(socketAuth("support.manage"));
adminIo.on("connection", (socket) => {
  const { user, session } = socket.data.auth;
  const ctx = { user, session, ip: socket.handshake.address };
  socket.join("admin-room");

  socket.on("admin:join_conversation",  (id) => { if (isUuid(id)) socket.join(`conversation:${id}`); });
  socket.on("admin:leave_conversation", (id) => { if (isUuid(id)) socket.leave(`conversation:${id}`); });

  socket.on("admin:send_message", async (data, cb) => {
    try {
      if (!socketAllow(socket)) return ack(cb, { ok: false, error: "rate_limited" });
      const content = socketMessage(data?.content);
      if (!content || !isUuid(data?.conversation_id)) return ack(cb, { ok: false, error: "invalid" });
      const conv = must(await supabase.from("support_conversations").select("id, user_id, statut")
        .eq("id", data.conversation_id).maybeSingle());
      if (!conv || conv.statut === "closed") return ack(cb, { ok: false, error: "conversation_unavailable" });
      const msg = await postSupportMessage({ conversationId: conv.id, senderType: "admin", senderId: user.id, content });
      await notify(conv.user_id, "support_reply", "Nouvelle réponse du support", content.slice(0, 140), { conversation_id: conv.id });
      ack(cb, { ok: true, message: msg });
    } catch (e) { console.error("socket admin:send_message :", e.message); ack(cb, { ok: false }); }
  });

  socket.on("admin:close_conversation", async (payload) => {
    try { if (isUuid(payload?.conversation_id)) await setConversationStatus(payload.conversation_id, "closed", ctx); }
    catch (e) { console.error("socket close :", e.message); }
  });
  socket.on("admin:reopen_conversation", async (payload) => {
    try { if (isUuid(payload?.conversation_id)) await setConversationStatus(payload.conversation_id, "in_progress", ctx); }
    catch (e) { console.error("socket reopen :", e.message); }
  });
});

// =====================================================
//  AIDES MÉTIER
// =====================================================
const usedReauth = new Map();

function cleanSocial(v) {
  if (v === undefined || v === null || v === "") return {};
  let obj = v;
  if (typeof v === "string") {
    try { obj = JSON.parse(v); } catch (_) { throw new HttpError(400, "reseaux invalide."); }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new HttpError(400, "reseaux invalide.");
  const out = {};
  for (const k of Object.keys(obj).slice(0, S.candidacies.maxSocialLinks)) {
    if (!/^[a-z0-9_]{1,30}$/i.test(k) || typeof obj[k] !== "string") continue;
    const t = obj[k].replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 200);
    if (t && !/^(javascript|data|vbscript):/i.test(t)) out[k] = t;
  }
  return out;
}

async function checkAndUpdateIPSession(ip, user) {
  const { data: existing } = await supabase.from("ip_sessions").select("*").eq("ip_address", ip).maybeSingle();
  const now = new Date();
  if (existing) {
    const diffMin  = (now - new Date(existing.last_seen)) / 60000;
    const newCount = diffMin > S.votes.ipWindowMinutes ? 1 : (existing.vote_count || 0) + 1;
    const flagged  = newCount > S.votes.ipMaxVotesPerWindow;
    await supabase.from("ip_sessions").update({
      last_seen: now.toISOString(), vote_count: newCount, voter_email: user.email, flagged
    }).eq("ip_address", ip);
    if (flagged && !existing.flagged) {
      await logFraud("IP_RATE_EXCEEDED", `IP ${ip} : ${newCount} votes en ${S.votes.ipWindowMinutes} min`, ip, user);
    }
    return { flagged };
  }
  await supabase.from("ip_sessions").insert({ ip_address: ip, voter_email: user.email, vote_count: 1, flagged: false });
  return { flagged: false };
}

function verifyReauth(user, profile, idToken) {
  if (profile.googleId !== user.google_id) {
    throw new HttpError(403, "La reconnexion Google ne correspond pas à ce compte.", { code: "reauth_required" });
  }
  if (!profile.iat || Date.now() / 1000 - profile.iat > S.google.reauthMaxAgeSeconds) {
    throw new HttpError(403, "Confirmation Google trop ancienne. Reconnectez-vous à Google puis réessayez.", { code: "reauth_required" });
  }
  const h = sha256(idToken);
  if (usedReauth.has(h)) {
    throw new HttpError(403, "Confirmation déjà utilisée. Reconnectez-vous à Google pour confirmer à nouveau.", { code: "reauth_required" });
  }
  return h;
}

const providerFromNetwork = (n) => (n === "airtel" ? "airtel_money" : n === "moov" ? "moov_money" : "mobile_money");

function requireMobileMoney(user) {
  if (!user.mm_phone) {
    throw new HttpError(409, "Enregistrez d'abord votre numéro Mobile Money dans « Mon compte ».", { code: "mobile_money_required" });
  }
}

const paymentMessage = (statut, completedMsg) =>
  statut === "completed" || statut === "paid" ? completedMsg
    : statut === "failed" ? "❌ Le paiement a échoué."
    : statut === "cancelled" ? "❌ Le paiement a été annulé."
    : "⏳ Paiement en cours de vérification, patientez quelques instants.";

// =====================================================
//  SANTÉ
// =====================================================
app.get("/api/health", wrap(async (_req, res) => {
  const { error } = await supabase.from("contests").select("id").limit(1);
  return ok(res, { app: S.app.name, version: S.app.version, timestamp: nowIso(), database: error ? "unreachable" : "ok" });
}));

// =====================================================
//  AUTHENTIFICATION — Google OAuth uniquement
// =====================================================
app.post("/api/auth/google", authLimiter, wrap(async (req, res) => {
  const profile = await verifyGoogleIdToken(req.body?.id_token);

  let user = must(await supabase.from("users").select("*").eq("google_id", profile.googleId).maybeSingle());
  if (!user) {
    // Rattachement d'un compte historique (même e-mail Google vérifié) ou création automatique
    const legacy = must(await supabase.from("users").select("*").ilike("email", escapeLike(profile.email)).maybeSingle());
    if (legacy) {
      if (legacy.google_id && legacy.google_id !== profile.googleId) {
        throw new HttpError(409, "Cette adresse e-mail est déjà associée à un autre compte Google.");
      }
      user = legacy;
    } else {
      const slug = await uniqueSlug("users", profile.name);
      const { data: created, error } = await supabase.from("users").insert({
        nom: profile.name, email: profile.email, role: ROLE_USER, statut: "active",
        google_id: profile.googleId, avatar_url: profile.picture, slug
      }).select("*").single();
      if (error) {
        if (error.code !== "23505") throw error;
        user = must(await supabase.from("users").select("*").eq("google_id", profile.googleId).maybeSingle());
        if (!user) throw error;
      } else user = created;
    }
  }

  const status = await enforceAccountStatus(user);
  if (status.blocked) throw new HttpError(403, status.blocked);
  user = status.user;

  const upd = { last_login_at: nowIso() };
  if (!user.google_id) upd.google_id = profile.googleId;
  if (!user.avatar_url && profile.picture) upd.avatar_url = profile.picture;
  if (!user.nom) upd.nom = profile.name;
  if (!user.slug) upd.slug = await uniqueSlug("users", user.nom || profile.name);
  const role = effectiveRole({ ...user, google_id: profile.googleId, email: profile.email });
  if (role === ROLE_SUPER && user.role !== ROLE_SUPER) upd.role = ROLE_SUPER;
  if (role !== ROLE_SUPER && user.role === ROLE_SUPER) upd.role = ROLE_ADMIN;
  user = must(await supabase.from("users").update(upd).eq("id", user.id).select("*").single());

  if (req.auth) await revokeUserSessions(req.auth.user.id, "replaced", { onlyId: req.auth.session.id }).catch(() => {});
  const { token } = await createSession(user, req);
  setSessionCookie(res, token);

  return ok(res, { user: selfView(user), message: "Connexion Google réussie." });
}));

app.post("/api/auth/logout", wrap(async (req, res) => {
  if (req.auth) await revokeUserSessions(req.auth.user.id, "logout", { onlyId: req.auth.session.id });
  clearSessionCookie(res);
  return ok(res, { message: "Déconnecté." });
}));

app.post("/api/auth/logout-all", requireAuth, wrap(async (req, res) => {
  const keepCurrent = req.body?.keep_current === true;
  const n = await revokeUserSessions(req.auth.user.id, "logout_all", keepCurrent ? { exceptId: req.auth.session.id } : {});
  if (!keepCurrent) clearSessionCookie(res);
  return ok(res, { revoked: n });
}));

app.get("/api/auth/sessions", requireAuth, wrap(async (req, res) => {
  const rows = must(await supabase.from("user_sessions")
    .select("id, device_label, ip_address, created_at, last_seen_at, expires_at")
    .eq("user_id", req.auth.user.id).is("revoked_at", null).gt("expires_at", nowIso())
    .order("last_seen_at", { ascending: false }));
  return ok(res, { sessions: rows.map(s => ({ ...s, current: s.id === req.auth.session.id })) });
}));

app.delete("/api/auth/sessions/:id", requireAuth, wrap(async (req, res) => {
  const id = needUuid(req.params.id, "session");
  const n = await revokeUserSessions(req.auth.user.id, "user_revoked", { onlyId: id });
  if (!n) throw new HttpError(404, "Session introuvable.");
  if (id === req.auth.session.id) clearSessionCookie(res);
  return ok(res, { message: "Session révoquée." });
}));

// =====================================================
//  MON COMPTE
// =====================================================
async function sendMe(req, res) {
  const { count } = await supabase.from("notifications").select("id", { count: "exact", head: true })
    .eq("user_id", req.auth.user.id).is("read_at", null);
  return ok(res, { user: selfView(req.auth.user), unread_notifications: count || 0 });
}
app.get("/api/me", requireAuth, wrap(sendMe));
app.get("/api/auth/me", requireAuth, wrap(sendMe));

app.patch("/api/me", requireAuth, wrap(async (req, res) => {
  const b = req.body || {};
  const upd = {};
  if (b.nom !== undefined)    upd.nom    = cleanText(b.nom, { min: 2, max: S.profile.nameMax, required: true, name: "nom" });
  if (b.prenom !== undefined) upd.prenom = cleanText(b.prenom, { max: S.profile.nameMax, name: "prenom" });
  if (b.ville !== undefined)  upd.ville  = cleanText(b.ville, { max: 80, name: "ville" });
  if (b.pays !== undefined)   upd.pays   = cleanText(b.pays, { max: 80, name: "pays" });
  if (b.bio !== undefined)    upd.bio    = cleanText(b.bio, { max: S.profile.bioMax, name: "bio" });
  if (b.date_naissance !== undefined) {
    if (!b.date_naissance) upd.date_naissance = null;
    else {
      const d = new Date(b.date_naissance);
      if (isNaN(d.getTime()) || d.getFullYear() < 1900 || d > new Date()) throw new HttpError(400, "date_naissance invalide.");
      upd.date_naissance = d.toISOString().slice(0, 10);
    }
  }
  if (!Object.keys(upd).length) throw new HttpError(400, "Aucun champ à mettre à jour.");
  const user = must(await supabase.from("users").update(upd).eq("id", req.auth.user.id).select("*").single());
  return ok(res, { user: selfView(user) });
}));

// Numéro Mobile Money principal (un seul par compte)
app.put("/api/me/mobile-money", requireAuth, wrap(async (req, res) => {
  const user = req.auth.user;
  const phone = normalizePhone(req.body?.phone);
  if (!isValidPhone(phone)) throw new HttpError(400, "Numéro Mobile Money invalide.");
  const network = req.body?.network
    ? pickEnum(String(req.body.network).toLowerCase(), S.mobileMoney.networks, "network")
    : detectNetwork(phone);
  if (!network) throw new HttpError(400, "Réseau non détecté : précisez 'airtel' ou 'moov'.");
  if (user.mm_phone === phone && user.mm_network === network) return ok(res, { user: selfView(user), unchanged: true });

  must(await supabase.from("user_phone_history").insert({
    user_id: user.id, old_phone: user.mm_phone || null, new_phone: phone,
    old_network: user.mm_network || null, new_network: network,
    ip_address: clientIP(req), session_id: req.auth.session.id
  }).select("id"));
  const updated = must(await supabase.from("users")
    .update({ mm_phone: phone, mm_network: network, mm_phone_updated_at: nowIso() })
    .eq("id", user.id).select("*").single());

  await notify(user.id, "security", "Numéro Mobile Money modifié",
    `Votre numéro Mobile Money est maintenant ••••${phone.slice(-4)}. Si ce n'est pas vous, déconnectez vos appareils.`, {});
  return ok(res, { user: selfView(updated), message: "Numéro Mobile Money enregistré." });
}));

app.get("/api/me/mobile-money/history", requireAuth, wrap(async (req, res) => {
  const rows = must(await supabase.from("user_phone_history")
    .select("id, old_phone, new_phone, old_network, new_network, changed_at")
    .eq("user_id", req.auth.user.id).order("changed_at", { ascending: false }).limit(100));
  return ok(res, { history: rows });
}));

// Photo de profil
const avatarSelf = (req, res, next) => {
  if (req.params.id !== "me" && req.params.id !== req.auth.user.id) return fail(res, "Accès refusé.", 403);
  next();
};
const setAvatar = wrap(async (req, res) => {
  if (!req.file) throw new HttpError(400, 'Aucun fichier reçu (champ attendu : "photo").');
  const url = await uploadPhotoToHost(req.file);
  const user = must(await supabase.from("users").update({ avatar_url: url }).eq("id", req.auth.user.id).select("*").single());
  return ok(res, { user: selfView(user), message: "Photo de profil mise à jour." });
});
const clearAvatar = wrap(async (req, res) => {
  const user = must(await supabase.from("users").update({ avatar_url: null }).eq("id", req.auth.user.id).select("*").single());
  return ok(res, { user: selfView(user), message: "Photo de profil supprimée." });
});
app.post("/api/me/avatar", requireAuth, uploadLimiter, uploadOne("photo"), setAvatar);
app.delete("/api/me/avatar", requireAuth, clearAvatar);
app.post("/api/users/:id/avatar", requireAuth, avatarSelf, uploadLimiter, uploadOne("photo"), setAvatar);
app.delete("/api/users/:id/avatar", requireAuth, avatarSelf, clearAvatar);

// Upload autonome (compte requis)
app.post("/api/upload/photo", requireAuth, uploadLimiter, uploadOne("photo"), wrap(async (req, res) => {
  if (!req.file) throw new HttpError(400, 'Aucun fichier reçu (champ attendu : "photo").');
  return ok(res, { photo_url: await uploadPhotoToHost(req.file) });
}));

// Profils publics (aucune donnée personnelle)
app.get("/api/users/by-slug/:slug", wrap(async (req, res) => {
  if (!/^[a-z0-9-]{1,80}$/.test(req.params.slug)) throw new HttpError(404, "Profil introuvable.");
  const u = must(await supabase.from("users").select("id, nom, avatar_url, slug, created_at, statut").eq("slug", req.params.slug).maybeSingle());
  if (!u || u.statut === "banned") throw new HttpError(404, "Profil introuvable.");
  return ok(res, { user: publicView(u) });
}));
app.get("/api/users/:id/profile", wrap(async (req, res) => {
  const u = must(await supabase.from("users").select("id, nom, avatar_url, slug, created_at, statut").eq("id", needUuid(req.params.id)).maybeSingle());
  if (!u || u.statut === "banned") throw new HttpError(404, "Profil introuvable.");
  return ok(res, { user: publicView(u) });
}));

// Historique centralisé de l'espace personnel
app.get("/api/me/history", requireAuth, wrap(async (req, res) => {
  const uid = req.auth.user.id;
  const lim = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
  const desc = { ascending: false };
  const [votes, candidacies, tickets, gains, withdrawals, entries] = (await Promise.all([
    supabase.from("payments").select("id, quantite_votes, montant, statut, provider, created_at, candidates(id, nom, pseudo, slug, photo_url)")
      .eq("user_id", uid).order("created_at", desc).limit(lim),
    supabase.from("candidates").select(`${CANDIDATE_PUBLIC}, contests(id, titre)`).eq("user_id", uid).order("created_at", desc).limit(lim),
    supabase.from("tombola_participations").select("id, tombola_id, quantite_tickets, montant, statut, created_at, tombolas(titre)")
      .eq("user_id", uid).order("created_at", desc).limit(lim),
    supabase.from("tombola_gagnants").select("id, rang, created_at, tombola_id, tombolas(titre), tombola_lots(nom)")
      .eq("user_id", uid).order("created_at", desc).limit(lim),
    supabase.from("withdrawal_requests").select("id, contest_id, candidate_id, amount, statut, created_at, paid_at")
      .eq("user_id", uid).order("created_at", desc).limit(lim),
    supabase.from("financial_ledger").select("id, entry_type, direction, amount, currency, reference_type, reference_id, created_at")
      .eq("user_id", uid).order("created_at", desc).limit(lim)
  ])).map(must);

  const timeline = [
    ...votes.map(v => ({ type: "vote", id: v.id, at: v.created_at, statut: v.statut, amount: v.montant, label: `${v.quantite_votes} vote(s)`, candidate: v.candidates || null })),
    ...candidacies.map(c => ({ type: "candidature", id: c.id, at: c.created_at, statut: c.statut, label: c.contests?.titre || "Concours", candidate: { id: c.id, nom: c.nom, slug: c.slug } })),
    ...tickets.map(t => ({ type: "tombola_ticket", id: t.id, at: t.created_at, statut: t.statut, amount: t.montant, label: `${t.quantite_tickets} ticket(s) — ${t.tombolas?.titre || "Tombola"}` })),
    ...gains.map(g => ({ type: "tombola_gain", id: g.id, at: g.created_at, statut: "won", label: `${g.tombola_lots?.nom || "Lot"} — ${g.tombolas?.titre || "Tombola"}` })),
    ...withdrawals.map(w => ({ type: "retrait", id: w.id, at: w.created_at, statut: w.statut, amount: w.amount, label: "Retrait" }))
  ].sort((a, b) => new Date(b.at) - new Date(a.at)).slice(0, lim);

  return ok(res, {
    timeline,
    votes, candidacies, tombola_participations: tickets, tombola_gains: gains, withdrawals, transactions: entries,
    totals: {
      votes: sum(votes.filter(v => v.statut === "completed"), v => v.quantite_votes),
      spent: sum(votes.filter(v => v.statut === "completed"), v => v.montant)
        + sum(tickets.filter(t => t.statut === "paid"), t => t.montant)
    }
  });
}));

// Notifications (strictement personnelles)
app.get("/api/notifications", requireAuth, wrap(async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("notifications").select("id, type, title, body, data, read_at, created_at", { count: "exact" })
    .eq("user_id", req.auth.user.id).order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.unread === "true") q = q.is("read_at", null);
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { notifications: data, total: count, page, limit });
}));
app.post("/api/notifications/read-all", requireAuth, wrap(async (req, res) => {
  const { error } = await supabase.from("notifications").update({ read_at: nowIso() })
    .eq("user_id", req.auth.user.id).is("read_at", null);
  if (error) throw error;
  return ok(res, { message: "Notifications marquées comme lues." });
}));
app.post("/api/notifications/:id/read", requireAuth, wrap(async (req, res) => {
  const row = must(await supabase.from("notifications").update({ read_at: nowIso() })
    .eq("id", needUuid(req.params.id)).eq("user_id", req.auth.user.id).select("id").maybeSingle());
  if (!row) throw new HttpError(404, "Notification introuvable.");
  return ok(res, { message: "Notification lue." });
}));
app.delete("/api/notifications/:id", requireAuth, wrap(async (req, res) => {
  const row = must(await supabase.from("notifications").delete()
    .eq("id", needUuid(req.params.id)).eq("user_id", req.auth.user.id).select("id").maybeSingle());
  if (!row) throw new HttpError(404, "Notification introuvable.");
  return ok(res, { message: "Notification supprimée." });
}));

// =====================================================
//  CONCOURS & CLASSEMENT (publics)
// =====================================================
app.get("/api/contests", wrap(async (req, res) => {
  let q = supabase.from("contests").select("*").order("created_at", { ascending: false });
  if (req.query.statut) q = q.eq("statut", pickEnum(String(req.query.statut), S.contests.statuses, "statut"));
  return ok(res, { contests: must(await q) });
}));

app.get("/api/contests/active", wrap(async (_req, res) => {
  const contest = must(await supabase.from("contests").select("*").eq("statut", "active")
    .order("created_at", { ascending: false }).limit(1).maybeSingle());
  if (!contest) throw new HttpError(404, "Aucun concours actif.");
  const [{ count: totalCandidates }, paid] = await Promise.all([
    supabase.from("candidates").select("id", { count: "exact", head: true }).eq("contest_id", contest.id).eq("statut", "validated"),
    supabase.from("payments").select("montant, montant_confirme, quantite_votes").eq("contest_id", contest.id).eq("statut", "completed")
  ]);
  const rows = must(paid);
  const totalVotes = sum(rows, p => p.quantite_votes);
  const totalRevenue = sum(rows, p => p.montant_confirme ?? p.montant);
  const split = S.contests.defaultRewardSplit;
  return ok(res, {
    contest,
    stats: {
      totalCandidates, totalVotes, totalRevenue,
      rewards: {
        first:  (totalRevenue * (contest.reward_1st ?? split[0])) / 100,
        second: (totalRevenue * (contest.reward_2nd ?? split[1])) / 100,
        third:  (totalRevenue * (contest.reward_3rd ?? split[2])) / 100
      }
    }
  });
}));

// Concours actuellement disponibles (actifs et non terminés) — aperçu de la page d'accueil
app.get("/api/contests/available", wrap(async (req, res) => {
  const limit = Math.min(24, Math.max(1, parseInt(req.query.limit, 10) || 12));
  const contests = must(await supabase.from("contests").select("*")
    .eq("statut", "active").gt("date_fin", nowIso())
    .order("date_fin", { ascending: true }).limit(limit));
  const split = S.contests.defaultRewardSplit;
  const now = Date.now();

  const items = await Promise.all(contests.map(async (c) => {
    const [count, paid, top] = await Promise.all([
      supabase.from("candidates").select("id", { count: "exact", head: true }).eq("contest_id", c.id).eq("statut", "validated"),
      supabase.from("payments").select("montant, montant_confirme, quantite_votes").eq("contest_id", c.id).eq("statut", "completed"),
      supabase.from("candidates").select("id, nom, pseudo, slug, photo_url, total_votes")
        .eq("contest_id", c.id).eq("statut", "validated").order("total_votes", { ascending: false }).limit(3)
    ]);
    const rows = must(paid);
    const totalRevenue = sum(rows, p => p.montant_confirme ?? p.montant);
    return {
      ...c,
      started: new Date(c.date_debut).getTime() <= now,
      time_remaining_ms: Math.max(0, new Date(c.date_fin).getTime() - now),
      stats: {
        totalCandidates: count.count || 0,
        totalVotes: sum(rows, p => p.quantite_votes),
        totalRevenue,
        rewards: {
          first:  (totalRevenue * (c.reward_1st ?? split[0])) / 100,
          second: (totalRevenue * (c.reward_2nd ?? split[1])) / 100,
          third:  (totalRevenue * (c.reward_3rd ?? split[2])) / 100
        }
      },
      top_candidates: must(top)
    };
  }));
  return ok(res, { contests: items, total: items.length });
}));

app.get("/api/contests/:id", wrap(async (req, res) => {
  const c = must(await supabase.from("contests").select("*").eq("id", needUuid(req.params.id)).maybeSingle());
  if (!c) throw new HttpError(404, "Concours introuvable.");
  return ok(res, { contest: c });
}));

app.get("/api/contests/:id/rewards", wrap(async (req, res) => {
  const id = needUuid(req.params.id);
  const contest = must(await supabase.from("contests").select("*").eq("id", id).maybeSingle());
  if (!contest) throw new HttpError(404, "Concours introuvable.");
  const paid = must(await supabase.from("payments").select("montant, montant_confirme").eq("contest_id", id).eq("statut", "completed"));
  const totalRevenue = sum(paid, p => p.montant_confirme ?? p.montant);
  const top = must(await supabase.from("candidates").select("id, nom, pseudo, photo_url, slug, total_votes")
    .eq("contest_id", id).eq("statut", "validated").order("total_votes", { ascending: false }).limit(3));
  const split = S.contests.defaultRewardSplit;
  const pct = [contest.reward_1st ?? split[0], contest.reward_2nd ?? split[1], contest.reward_3rd ?? split[2]];
  const rewards = top.map((c, i) => ({ rank: i + 1, candidate: c, percentage: pct[i] || 0, amount: Math.floor((totalRevenue * (pct[i] || 0)) / 100) }));
  const withdrawals = must(await supabase.from("withdrawal_requests").select("candidate_id, amount, statut")
    .eq("contest_id", id).order("created_at", { ascending: true }));
  return ok(res, { totalRevenue, rewards, withdrawals });
}));

app.get("/api/leaderboard", wrap(async (req, res) => {
  let q = supabase.from("candidates").select("id, nom, pseudo, slug, photo_url, total_votes, reseaux")
    .eq("statut", "validated").order("total_votes", { ascending: false });
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  const top = req.query.top ?? "10";
  if (top !== "all") q = q.limit(Math.min(200, Math.max(1, parseInt(top, 10) || 10)));
  const ranked = must(await q).map((c, i) => ({ ...c, position: i + 1 }));
  const totalVotes = sum(ranked, c => c.total_votes);
  return ok(res, {
    leaderboard: ranked.map(c => ({ ...c, percentage: totalVotes > 0 ? (((c.total_votes || 0) / totalVotes) * 100).toFixed(2) : "0.00" })),
    totalVotes
  });
}));

app.get("/api/leaderboard/history", wrap(async (req, res) => {
  const cid = needUuid(req.query.contest_id, "contest_id");
  const data = must(await supabase.from("votes").select("candidate_id, quantite, created_at, candidates(nom, pseudo, photo_url)")
    .eq("contest_id", cid).order("created_at", { ascending: true }));
  const byDay = {};
  data.forEach(v => {
    const day = v.created_at.slice(0, 10);
    byDay[day] = byDay[day] || {};
    byDay[day][v.candidate_id] = byDay[day][v.candidate_id] || {
      candidate_id: v.candidate_id, nom: v.candidates?.nom, pseudo: v.candidates?.pseudo, photo_url: v.candidates?.photo_url, votes: 0
    };
    byDay[day][v.candidate_id].votes += v.quantite;
  });
  const history = Object.entries(byDay).map(([date, cs]) => ({
    date, ranking: Object.values(cs).sort((a, b) => b.votes - a.votes).map((c, i) => ({ ...c, position: i + 1 }))
  }));
  return ok(res, { history });
}));

// =====================================================
//  CANDIDATS
// =====================================================
app.get("/api/candidates", wrap(async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("candidates").select(CANDIDATE_PUBLIC, { count: "exact" })
    .eq("statut", "validated").order("total_votes", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  const search = cleanSearch(req.query.search);
  if (search) q = q.or(`nom.ilike.%${search}%,pseudo.ilike.%${search}%`);
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { candidates: data.map((c, i) => ({ ...c, position: offset + i + 1 })), total: count, page, limit });
}));

app.get("/api/candidates/slug/:slug", wrap(async (req, res) => {
  if (!/^[a-z0-9-]{1,120}$/.test(req.params.slug)) throw new HttpError(404, "Candidat introuvable.");
  const c = must(await supabase.from("candidates").select(CANDIDATE_PUBLIC).eq("slug", req.params.slug).eq("statut", "validated").maybeSingle());
  if (!c) throw new HttpError(404, "Candidat introuvable.");
  const { count } = await supabase.from("candidates").select("id", { count: "exact", head: true })
    .eq("contest_id", c.contest_id).eq("statut", "validated").gt("total_votes", c.total_votes);
  return ok(res, { candidate: { ...c, position: (count || 0) + 1 } });
}));

async function resolveSlugAndRedirect(req, res) {
  try {
    const slug = req.params.slug;
    if (!/^[a-z0-9-]{1,120}$/.test(slug)) return res.redirect(302, `${S.server.baseUrl}/candidates.html?error=candidat_introuvable`);
    const { data: c } = await supabase.from("candidates").select("slug").eq("slug", slug).eq("statut", "validated").maybeSingle();
    if (!c) return res.redirect(302, `${S.server.baseUrl}/candidates.html?error=candidat_introuvable`);
    return res.redirect(302, `${S.server.baseUrl}/candidates.html?slug=${encodeURIComponent(c.slug)}`);
  } catch (_) {
    return res.redirect(302, `${S.server.baseUrl}/candidates.html?error=erreur_serveur`);
  }
}
app.get("/vote/:slug", resolveSlugAndRedirect);
app.get("/candidat/:slug", resolveSlugAndRedirect);

app.get("/api/candidates/:id", wrap(async (req, res) => {
  const c = must(await supabase.from("candidates").select(CANDIDATE_PUBLIC).eq("id", needUuid(req.params.id)).eq("statut", "validated").maybeSingle());
  if (!c) throw new HttpError(404, "Candidat introuvable.");
  return ok(res, { candidate: c });
}));

// Candidature : une seule par compte et par concours
app.post("/api/candidates/register", requireAuth, candidateLimiter, uploadOne("photo"), handlePhotoUpload, wrap(async (req, res) => {
  const user = req.auth.user;
  const b = req.body || {};
  const C = S.candidacies;
  const nom     = cleanText(b.nom ?? user.nom, { min: C.nameMin, max: C.nameMax, required: true, name: "nom" });
  const pseudo  = cleanText(b.pseudo, { min: C.pseudoMin, max: C.pseudoMax, name: "pseudo" });
  const bio     = cleanText(b.bio, { max: C.bioMax, name: "bio" });
  const reseaux = cleanSocial(b.reseaux);
  const contestId = needUuid(b.contest_id, "contest_id");

  const contest = must(await supabase.from("contests").select("id, statut, date_fin").eq("id", contestId).maybeSingle());
  if (!contest) throw new HttpError(404, "Concours introuvable.");
  if (!["draft", "active"].includes(contest.statut) || new Date(contest.date_fin) < new Date()) {
    throw new HttpError(400, "Ce concours n'accepte plus de nouvelles inscriptions.");
  }
  const mine = must(await supabase.from("candidates").select("id").eq("user_id", user.id).eq("contest_id", contestId).maybeSingle());
  if (mine) throw new HttpError(409, "Vous avez déjà une candidature pour ce concours.");
  if (pseudo) {
    const { count } = await supabase.from("candidates").select("id", { count: "exact", head: true })
      .eq("contest_id", contestId).eq("pseudo", pseudo);
    if (count > 0) throw new HttpError(409, "Ce pseudo est déjà pris dans ce concours.");
  }

  const slug = await uniqueSlug("candidates", pseudo || nom);
  const { data, error } = await supabase.from("candidates").insert({
    user_id: user.id, nom, pseudo, contest_id: contestId, slug,
    phone: user.mm_phone || null, email: user.email,
    photo_url: req.uploadedPhotoUrl || null, bio, reseaux, statut: "pending", ip_address: clientIP(req)
  }).select("id, nom, pseudo, slug, photo_url, statut").single();
  if (error) {
    if (error.code === "23505") throw new HttpError(409, "Vous avez déjà une candidature pour ce concours.");
    throw error;
  }
  await notify(user.id, "candidacy_received", "Candidature reçue", "Votre candidature est en attente de validation.", { candidate_id: data.id });
  return ok(res, { message: "Inscription reçue. Votre candidature est en attente de validation.", candidate: data }, 201);
}));

app.get("/api/me/candidacies", requireAuth, wrap(async (req, res) => {
  const rows = must(await supabase.from("candidates").select(`${CANDIDATE_OWNER}, contests(id, titre, statut, date_fin)`)
    .eq("user_id", req.auth.user.id).order("created_at", { ascending: false }));
  const out = [];
  for (const c of rows) {
    let balance = null;
    if (c.contests?.statut === "finished" && c.statut === "validated") {
      try { balance = await getClaimableRewardAmount(c.contest_id, c.id); } catch (_) { balance = null; }
    }
    out.push({ ...c, reward_balance: balance });
  }
  return ok(res, { candidacies: out });
}));

app.patch("/api/me/candidacies/:id", requireAuth, candidateLimiter, uploadOne("photo"), handlePhotoUpload, wrap(async (req, res) => {
  const id = needUuid(req.params.id);
  const c = must(await supabase.from("candidates").select("id, contest_id, statut").eq("id", id).eq("user_id", req.auth.user.id).maybeSingle());
  if (!c) throw new HttpError(404, "Candidature introuvable.");
  if (!["pending", "validated"].includes(c.statut)) throw new HttpError(403, "Cette candidature ne peut plus être modifiée.");
  const b = req.body || {};
  const upd = {};
  if (b.bio !== undefined)     upd.bio = cleanText(b.bio, { max: S.candidacies.bioMax, name: "bio" });
  if (b.reseaux !== undefined) upd.reseaux = cleanSocial(b.reseaux);
  if (b.pseudo !== undefined) {
    upd.pseudo = cleanText(b.pseudo, { min: S.candidacies.pseudoMin, max: S.candidacies.pseudoMax, name: "pseudo" });
    if (upd.pseudo) {
      const { count } = await supabase.from("candidates").select("id", { count: "exact", head: true })
        .eq("contest_id", c.contest_id).eq("pseudo", upd.pseudo).neq("id", id);
      if (count > 0) throw new HttpError(409, "Ce pseudo est déjà pris dans ce concours.");
    }
  }
  if (req.uploadedPhotoUrl) upd.photo_url = req.uploadedPhotoUrl;
  if (!Object.keys(upd).length) throw new HttpError(400, "Aucun champ à mettre à jour.");
  const data = must(await supabase.from("candidates").update(upd).eq("id", id).eq("user_id", req.auth.user.id).select(CANDIDATE_PUBLIC).single());
  return ok(res, { candidate: data });
}));

app.delete("/api/me/candidacies/:id", requireAuth, wrap(async (req, res) => {
  const row = must(await supabase.from("candidates").delete()
    .eq("id", needUuid(req.params.id)).eq("user_id", req.auth.user.id).eq("statut", "pending").select("id").maybeSingle());
  if (!row) throw new HttpError(404, "Candidature introuvable ou déjà traitée.");
  return ok(res, { message: "Candidature retirée." });
}));

// =====================================================
//  VOTES & PAIEMENTS
// =====================================================
app.post("/api/votes/initiate", requireAuth, voteLimiter, wrap(async (req, res) => {
  const user = req.auth.user;
  const b = req.body || {};
  const V = S.votes;
  const candidateId = needUuid(b.candidate_id, "candidate_id");
  const qty = cleanInt(b.quantite ?? 1, { min: V.minQuantity, max: V.maxQuantity, name: "quantite" });
  requireMobileMoney(user);

  const ip = clientIP(req);
  const { flagged } = await checkAndUpdateIPSession(ip, user);
  if (flagged) {
    await logFraud("VOTE_IP_FLAGGED", `Tentative de vote depuis IP suspecte : ${ip}`, ip, user, { candidate_id: candidateId, qty });
    throw new HttpError(429, "Activité suspecte détectée. Contactez le support.");
  }

  const candidate = must(await supabase.from("candidates").select("id, nom, contest_id, statut, user_id").eq("id", candidateId).maybeSingle());
  if (!candidate) throw new HttpError(404, "Candidat introuvable.");
  if (candidate.statut !== "validated") throw new HttpError(400, "Ce candidat n'est pas éligible au vote.");
  if (!V.allowSelfVote && candidate.user_id === user.id) throw new HttpError(403, "Vous ne pouvez pas voter pour votre propre candidature.");

  const contest = must(await supabase.from("contests").select("id, statut, date_debut, date_fin, prix_vote").eq("id", candidate.contest_id).maybeSingle());
  if (!contest || contest.statut !== "active") throw new HttpError(400, "Aucun concours actif pour ce candidat.");
  const now = new Date();
  if (now < new Date(contest.date_debut)) throw new HttpError(400, "Le concours n'a pas encore commencé.");
  if (now > new Date(contest.date_fin))   throw new HttpError(400, "Le concours est terminé.");

  const montant  = qty * (contest.prix_vote || V.defaultPriceFcfa);
  const network  = user.mm_network || detectNetwork(user.mm_phone);
  const provider = providerFromNetwork(network);

  // Anti double-paiement : réutilise un paiement identique encore en attente
  const reuseCut = new Date(Date.now() - S.payments.reuseWindowMinutes * 60000).toISOString();
  const reuse = must(await supabase.from("payments").select("id, payment_url, montant, quantite_votes")
    .eq("user_id", user.id).eq("candidate_id", candidate.id).eq("quantite_votes", qty).eq("statut", "pending")
    .not("payment_url", "is", null).gt("created_at", reuseCut).order("created_at", { ascending: false }).limit(1).maybeSingle());
  if (reuse) {
    return ok(res, { payment_id: reuse.id, payment_url: reuse.payment_url, provider, network, montant: reuse.montant, quantite: reuse.quantite_votes, statut: "pending", reused: true,
      message: "Un paiement identique est déjà en attente : utilisez le même lien." }, 200);
  }

  // Plafonds par compte
  const since = new Date(Date.now() - 86400000).toISOString();
  const recent = must(await supabase.from("payments").select("quantite_votes")
    .eq("user_id", user.id).in("statut", ["pending", "completed"]).gt("created_at", since));
  if (sum(recent, p => p.quantite_votes) + qty > V.maxPerUserPerDay) {
    await logFraud("VOTE_DAILY_CAP", `Plafond quotidien atteint (${user.id})`, ip, user, { qty });
    throw new HttpError(429, "Limite quotidienne de votes atteinte pour votre compte.");
  }
  const { count: pendingCount } = await supabase.from("payments").select("id", { count: "exact", head: true })
    .eq("user_id", user.id).eq("statut", "pending").gt("created_at", new Date(Date.now() - 30 * 60000).toISOString());
  if ((pendingCount || 0) >= V.maxPendingPerUser) throw new HttpError(429, "Trop de paiements en attente. Finalisez-les ou patientez.");

  const payment = must(await supabase.from("payments").insert({
    user_id: user.id, candidate_id: candidate.id, contest_id: contest.id,
    voter_email: user.email, voter_name: user.nom, voter_phone: user.mm_phone,
    montant, quantite_votes: qty, statut: "pending", provider,
    ip_address: ip, user_agent: String(req.headers["user-agent"] || "").slice(0, 400)
  }).select("id").single());

  let result;
  try {
    result = await initiatePayment({
      amount: montant, phone: user.mm_phone, name: user.nom,
      article: [{ description: `${qty} vote(s) — ${candidate.nom}`, montant }],
      personalInfo: [{ payment_id: payment.id, type: "vote" }],
      returnUrl: `${S.server.baseUrl}/votes.html?payment_id=${payment.id}`
    });
  } catch (e) {
    await supabase.from("payments").update({ statut: "failed", payment_raw_status: "init_failed", updated_at: nowIso() }).eq("id", payment.id);
    throw e;
  }
  must(await supabase.from("payments").update({
    payment_reference: result.token, payment_url: result.paymentUrl, payment_raw_status: "pending"
  }).eq("id", payment.id).select("id"));

  return ok(res, {
    payment_id: payment.id, payment_url: result.paymentUrl, provider, network,
    montant, quantite: qty, statut: "pending", message: "✅ Paiement initié. Validez le paiement sur votre téléphone."
  }, 201);
}));

async function sendVoteHistory(req, res) {
  const uid = req.auth.user.id;
  const all = req.query.all === "true";
  let q = supabase.from("payments")
    .select("id, quantite_votes, montant, statut, moyen_paiement, provider, created_at, contest_id, candidates(id, nom, pseudo, slug, photo_url)")
    .eq("user_id", uid).order("created_at", { ascending: false }).limit(200);
  if (!all) q = q.eq("statut", "completed");
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  const history = must(await q);
  const done = history.filter(p => p.statut === "completed");
  return ok(res, { history, totalVotes: sum(done, p => p.quantite_votes), totalSpent: sum(done, p => p.montant) });
}
app.get("/api/votes/my-history", requireAuth, wrap(sendVoteHistory));
app.get("/api/votes/history", requireAuth, wrap(sendVoteHistory));

app.get("/api/payments/return/:paymentId", requireAuth, paymentLimiter, wrap(async (req, res) => {
  let p = must(await supabase.from("payments").select("*, candidates(nom, slug, photo_url)")
    .eq("id", needUuid(req.params.paymentId, "paymentId")).eq("user_id", req.auth.user.id).maybeSingle());
  if (!p) throw new HttpError(404, "Paiement introuvable.");
  const fresh = await resyncIfPending("vote", p);
  p = { ...p, ...fresh, candidates: p.candidates };
  return ok(res, {
    payment_id: p.id, statut: p.statut, votes: p.quantite_votes, montant: p.montant,
    moyen_paiement: p.moyen_paiement || null, candidate: p.candidates || null,
    message: paymentMessage(p.statut, `✅ Merci ${p.voter_name} ! Vos ${p.quantite_votes} vote(s) ont bien été enregistrés.`)
  });
}));

app.get("/api/payments/status/:paymentId", requireAuth, paymentLimiter, wrap(async (req, res) => {
  let p = must(await supabase.from("payments").select("*")
    .eq("id", needUuid(req.params.paymentId, "paymentId")).eq("user_id", req.auth.user.id).maybeSingle());
  if (!p) throw new HttpError(404, "Paiement introuvable.");
  p = await resyncIfPending("vote", p);
  return ok(res, { payment: {
    id: p.id, statut: p.statut, quantite_votes: p.quantite_votes, montant: p.montant, moyen_paiement: p.moyen_paiement,
    provider: p.provider, created_at: p.created_at, updated_at: p.updated_at, payment_raw_status: p.payment_raw_status
  } });
}));

// Callback unique Money Fusion (+ ancienne URL tombola, conservée pour les transactions en cours)
app.post("/api/payments/webhook", wrap(paymentsWebhookHandler));
app.post("/api/tombolas/payments/webhook", wrap(paymentsWebhookHandler));

// =====================================================
//  RETRAITS
// =====================================================
app.post("/api/withdrawals", requireAuth, withdrawalLimiter, wrap(async (req, res) => {
  const user = req.auth.user;
  const b = req.body || {};
  const W = S.withdrawals;

  const candidateId = needUuid(b.candidate_id, "candidate_id");
  const amount = cleanInt(b.amount, { min: W.minAmountFcfa, max: 100000000, name: "amount" });
  requireMobileMoney(user);
  if (String(b.confirm_phone_last4 || "") !== String(user.mm_phone).slice(-4)) {
    throw new HttpError(400, "Confirmation du numéro Mobile Money incorrecte (4 derniers chiffres).", { code: "confirmation_failed" });
  }
  if (Number(b.confirm_amount) !== amount) {
    throw new HttpError(400, "Le montant de confirmation ne correspond pas.", { code: "confirmation_failed" });
  }

  // Sécurité : délai après changement de numéro
  const lastChange = must(await supabase.from("user_phone_history").select("changed_at, old_phone")
    .eq("user_id", user.id).order("changed_at", { ascending: false }).limit(1).maybeSingle());
  if (lastChange && lastChange.old_phone && Date.now() - new Date(lastChange.changed_at).getTime() < W.phoneChangeCooldownHours * 3600000) {
    throw new HttpError(403, `Retrait indisponible pendant ${W.phoneChangeCooldownHours} h après un changement de numéro Mobile Money.`, { code: "phone_cooldown" });
  }

  // Le candidat doit appartenir au compte authentifié
  const cand = must(await supabase.from("candidates").select("id, contest_id, statut")
    .eq("id", candidateId).eq("user_id", user.id).maybeSingle());
  if (!cand || cand.statut !== "validated") throw new HttpError(404, "Candidature introuvable.");

  let reauthHash = null;
  if (W.requireReauth) {
    if (!b.reauth_id_token) throw new HttpError(403, "Reconnexion Google requise pour confirmer le retrait.", { code: "reauth_required" });
    reauthHash = verifyReauth(user, await verifyGoogleIdToken(b.reauth_id_token), b.reauth_id_token);
  }

  const bal = await getClaimableRewardAmount(cand.contest_id, cand.id);
  if (amount > bal.available) throw new HttpError(400, `Montant supérieur au solde disponible (${bal.available} FCFA).`);

  if (reauthHash) usedReauth.set(reauthHash, Date.now() + (S.google.reauthMaxAgeSeconds + 60) * 1000);
  const { data, error } = await supabase.rpc("create_withdrawal", {
    p_user_id: user.id, p_contest_id: cand.contest_id, p_candidate_id: cand.id, p_amount: amount,
    p_max_claimable: bal.reward, p_full_name: user.nom, p_phone: user.mm_phone,
    p_network: user.mm_network || detectNetwork(user.mm_phone) || "airtel", p_max_pending: W.maxPendingPerUser
  });
  if (error) throw error;
  if (!data?.ok) {
    if (data?.error === "exceeds_balance") throw new HttpError(400, `Montant supérieur au solde disponible (${data.available} FCFA).`);
    if (data?.error === "too_many_pending") throw new HttpError(429, "Trop de demandes de retrait en attente.");
    throw new HttpError(400, "Demande de retrait refusée.");
  }
  const wd = data.withdrawal;
  await notify(user.id, "withdrawal_requested", "Demande de retrait envoyée",
    `Votre demande de ${amount} FCFA sera traitée par un administrateur.`, { withdrawal_id: wd.id });
  return ok(res, {
    withdrawal: { id: wd.id, amount: wd.amount, statut: wd.statut, created_at: wd.created_at },
    message: "Demande de retrait envoyée. Elle sera traitée par un administrateur."
  }, 201);
}));

const sendMyWithdrawals = wrap(async (req, res) => {
  let q = supabase.from("withdrawal_requests")
    .select("id, contest_id, candidate_id, amount, statut, created_at, paid_at, admin_note")
    .eq("user_id", req.auth.user.id).order("created_at", { ascending: false }).limit(200);
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  if (req.query.candidate_id) q = q.eq("candidate_id", needUuid(req.query.candidate_id, "candidate_id"));
  return ok(res, { withdrawals: must(await q) });
});
app.get("/api/withdrawals", requireAuth, sendMyWithdrawals);
app.get("/api/me/withdrawals", requireAuth, sendMyWithdrawals);

// =====================================================
//  TOMBOLAS
// =====================================================
app.get("/api/tombolas", wrap(async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("tombolas").select(TOMBOLA_PUBLIC, { count: "exact" })
    .neq("statut", "draft").order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.statut) q = q.eq("statut", pickEnum(String(req.query.statut), S.tombolas.statuses, "statut"));
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { tombolas: data, total: count, page, limit });
}));

// Mes gains (déclaré avant /:id) — contient les contacts de retrait du lot
const sendMyGains = wrap(async (req, res) => {
  const data = must(await supabase.from("tombola_gagnants")
    .select("id, rang, created_at, tombolas(titre, contact_whatsapp, contact_email, contact_nom, contact_horaires, contact_instructions), tombola_lots(nom, description, images, valeur_estimee)")
    .eq("user_id", req.auth.user.id).order("created_at", { ascending: false }));
  return ok(res, { gains: data });
});
app.get("/api/tombolas/mes-gains", requireAuth, sendMyGains);
app.get("/api/me/tombola-gains", requireAuth, sendMyGains);

app.get("/api/tombolas/payments/return/:participationId", requireAuth, paymentLimiter, wrap(async (req, res) => {
  let p = must(await supabase.from("tombola_participations").select("*, tombolas(titre)")
    .eq("id", needUuid(req.params.participationId, "participationId")).eq("user_id", req.auth.user.id).maybeSingle());
  if (!p) throw new HttpError(404, "Participation introuvable.");
  const fresh = await resyncIfPending("tombola", p);
  p = { ...p, ...fresh, tombolas: p.tombolas };
  return ok(res, {
    participation_id: p.id, statut: p.statut, tickets: p.quantite_tickets, montant: p.montant, tombola: p.tombolas || null,
    message: paymentMessage(p.statut, `✅ Merci ${p.voter_name} ! Vos ${p.quantite_tickets} ticket(s) ont bien été enregistrés.`)
  });
}));

app.get("/api/tombolas/:id", wrap(async (req, res) => {
  const id = needUuid(req.params.id);
  const t = must(await supabase.from("tombolas").select(TOMBOLA_PUBLIC).eq("id", id).maybeSingle());
  if (!t || t.statut === "draft") throw new HttpError(404, "Tombola introuvable.");
  const lots = must(await supabase.from("tombola_lots").select("id, nom, description, valeur_estimee, images")
    .eq("tombola_id", id).order("created_at", { ascending: true }));
  const { data: paid } = await supabase.from("tombola_participations").select("quantite_tickets").eq("tombola_id", id).eq("statut", "paid");
  return ok(res, { tombola: t, lots, totalTickets: sum(paid, p => p.quantite_tickets) });
}));

app.get("/api/tombolas/:id/gagnants", wrap(async (req, res) => {
  const id = needUuid(req.params.id);
  const t = must(await supabase.from("tombolas").select("id, tirage_effectue").eq("id", id).maybeSingle());
  if (!t) throw new HttpError(404, "Tombola introuvable.");
  if (!t.tirage_effectue) throw new HttpError(404, "Le tirage n'a pas encore été effectué.");
  const rows = must(await supabase.from("tombola_gagnants")
    .select("id, rang, created_at, users(nom, avatar_url), tombola_lots(nom, description, images)")
    .eq("tombola_id", id).order("rang", { ascending: true }));
  return ok(res, { gagnants: rows.map(g => ({
    id: g.id, rang: g.rang, user: g.users ? { nom: g.users.nom, avatar_url: g.users.avatar_url } : null, lot: g.tombola_lots || null, created_at: g.created_at
  })) });
}));

app.get("/api/tombolas/:id/mes-tickets", requireAuth, wrap(async (req, res) => {
  const data = must(await supabase.from("tombola_participations").select("id, quantite_tickets, montant, statut, created_at")
    .eq("tombola_id", needUuid(req.params.id)).eq("user_id", req.auth.user.id).order("created_at", { ascending: false }));
  return ok(res, { participations: data, totalTickets: sum(data.filter(p => p.statut === "paid"), p => p.quantite_tickets) });
}));

app.post("/api/tombolas/:id/tickets", requireAuth, voteLimiter, wrap(async (req, res) => {
  const user = req.auth.user;
  const tombolaId = needUuid(req.params.id);
  const qty = cleanInt(req.body?.quantite ?? 1, { min: 1, max: S.tombolas.maxTicketsPerPurchase, name: "quantite" });
  requireMobileMoney(user);

  const t = must(await supabase.from("tombolas").select("*").eq("id", tombolaId).maybeSingle());
  if (!t || t.statut !== "active") throw new HttpError(400, "Cette tombola n'est pas active.");
  const now = new Date();
  if (now < new Date(t.date_debut)) throw new HttpError(400, "La tombola n'a pas encore commencé.");
  if (now > new Date(t.date_fin))   throw new HttpError(400, "La tombola est terminée.");

  const mine = must(await supabase.from("tombola_participations").select("quantite_tickets, statut, created_at")
    .eq("tombola_id", tombolaId).eq("user_id", user.id).in("statut", ["paid", "pending"]));
  const pendingCut = Date.now() - 30 * 60000;
  const counted = mine.filter(p => p.statut === "paid" || new Date(p.created_at).getTime() > pendingCut);
  if (t.max_tickets_par_user && sum(counted, p => p.quantite_tickets) + qty > t.max_tickets_par_user) {
    throw new HttpError(400, `Limite de ${t.max_tickets_par_user} ticket(s) par compte pour cette tombola.`);
  }
  if (mine.filter(p => p.statut === "pending" && new Date(p.created_at).getTime() > pendingCut).length >= S.tombolas.maxPendingPerUser) {
    throw new HttpError(429, "Trop de paiements en attente. Finalisez-les ou patientez.");
  }

  const reuseCut = new Date(Date.now() - S.payments.reuseWindowMinutes * 60000).toISOString();
  const reuse = must(await supabase.from("tombola_participations").select("id, payment_url, montant, quantite_tickets")
    .eq("user_id", user.id).eq("tombola_id", tombolaId).eq("quantite_tickets", qty).eq("statut", "pending")
    .not("payment_url", "is", null).gt("created_at", reuseCut).order("created_at", { ascending: false }).limit(1).maybeSingle());
  if (reuse) {
    return ok(res, { participation_id: reuse.id, payment_url: reuse.payment_url, montant: reuse.montant, quantite: reuse.quantite_tickets, statut: "pending", reused: true,
      message: "Un paiement identique est déjà en attente : utilisez le même lien." });
  }

  const montant = qty * Number(t.prix_ticket);
  const part = must(await supabase.from("tombola_participations").insert({
    tombola_id: tombolaId, user_id: user.id, quantite_tickets: qty, montant,
    voter_name: user.nom, voter_phone: user.mm_phone, voter_email: user.email, statut: "pending", ip_address: clientIP(req)
  }).select("id").single());

  let result;
  try {
    result = await initiatePayment({
      amount: montant, phone: user.mm_phone, name: user.nom,
      article: [{ description: `${qty} ticket(s) — ${t.titre || "Tombola"}`, montant }],
      personalInfo: [{ participation_id: part.id, type: "tombola" }],
      returnUrl: `${S.server.baseUrl}/tombola.html?id=${tombolaId}&participation_id=${part.id}`
    });
  } catch (e) {
    await supabase.from("tombola_participations").update({ statut: "failed", updated_at: nowIso() }).eq("id", part.id);
    throw e;
  }
  must(await supabase.from("tombola_participations").update({
    payment_reference: result.token, payment_url: result.paymentUrl
  }).eq("id", part.id).select("id"));

  return ok(res, {
    participation_id: part.id, payment_url: result.paymentUrl, montant, quantite: qty, statut: "pending",
    message: "✅ Paiement initié. Validez sur votre téléphone pour confirmer vos tickets."
  }, 201);
}));

// =====================================================
//  SUPPORT (utilisateur)
// =====================================================
app.post("/api/support/conversations", requireAuth, chatLimiter, wrap(async (req, res) => {
  const user = req.auth.user;
  const message = cleanText(req.body?.message_initial, { min: 1, max: S.support.maxMessageLength, required: true, name: "message_initial" });
  const sujet = cleanText(req.body?.sujet, { max: S.support.subjectMax, name: "sujet" }) || "Support";

  const { count } = await supabase.from("support_conversations").select("id", { count: "exact", head: true })
    .eq("user_id", user.id).in("statut", ["pending", "in_progress"]);
  if ((count || 0) >= S.support.maxOpenConversationsPerUser) {
    throw new HttpError(429, "Vous avez déjà plusieurs conversations ouvertes. Poursuivez-en une ou attendez sa clôture.");
  }
  const conversation = must(await supabase.from("support_conversations").insert({
    user_id: user.id, sujet, statut: "pending", ip_address: clientIP(req), last_message_at: nowIso()
  }).select("id, sujet, statut, last_message_at, created_at").single());
  must(await supabase.from("support_messages").insert({
    conversation_id: conversation.id, sender_type: "user", sender_id: user.id, content: message, message_type: "text"
  }).select("id"));
  adminIo.to("admin-room").emit("conversation:new", { conversation: { ...conversation, user_id: user.id } });
  return ok(res, { conversation, message: "Conversation ouverte. Un agent vous répondra bientôt." }, 201);
}));

app.get("/api/support/conversations", requireAuth, wrap(async (req, res) => {
  const data = must(await supabase.from("support_conversations").select("id, sujet, statut, last_message_at, created_at")
    .eq("user_id", req.auth.user.id).order("last_message_at", { ascending: false }));
  return ok(res, { conversations: data });
}));

async function ownConversationOr404(req) {
  const conv = must(await supabase.from("support_conversations").select("id, user_id, statut")
    .eq("id", needUuid(req.params.id, "conversation")).eq("user_id", req.auth.user.id).maybeSingle());
  if (!conv) throw new HttpError(404, "Conversation introuvable.");
  return conv;
}
app.get("/api/support/conversations/:id/messages", requireAuth, wrap(async (req, res) => {
  const conv = await ownConversationOr404(req);
  const data = must(await supabase.from("support_messages").select("id, sender_type, content, message_type, created_at, image_url")
    .eq("conversation_id", conv.id).order("created_at", { ascending: true }));
  return ok(res, { messages: data, statut: conv.statut });
}));
app.post("/api/support/conversations/:id/messages", requireAuth, chatLimiter, uploadOne("photo"), wrap(async (req, res) => {
  const conv = await ownConversationOr404(req);
  if (conv.statut === "closed") throw new HttpError(400, "Cette conversation est fermée.");
  const content = cleanText(req.body?.content, { max: S.support.maxMessageLength, name: "content" });
  if (!content && !req.file) throw new HttpError(400, "content ou une image est requis.");
  const imageUrl = req.file ? await uploadPhotoToHost(req.file) : null;
  const msg = await postSupportMessage({ conversationId: conv.id, senderType: "user", senderId: req.auth.user.id, content, imageUrl });
  return ok(res, { message: msg }, 201);
}));

// =====================================================
//  ADMINISTRATION — permissions granulaires + audit
// =====================================================
const adminRouter = express.Router();
adminRouter.use(requireAuth, requireAdminRole, adminLimiter);

/**
 * Déclare une route admin : permission requise + journal d'audit automatique
 * (écrit uniquement si la réponse est un succès). Le dernier argument est le gestionnaire.
 */
function adm(method, path, permission, action, ...handlers) {
  const last = handlers.pop();
  adminRouter[method](path, requirePermission(permission), ...handlers, wrap(async (req, res) => {
    if (action) {
      res.on("finish", () => {
        if (res.statusCode >= 400) return;
        const t = res.locals.audit || {};
        auditLog(ctxOf(req), action, {
          type: t.type, id: t.id,
          details: { params: req.params, query: req.method === "GET" ? req.query : undefined, body: req.body, ...(t.details || {}) }
        });
      });
    }
    await last(req, res);
  }));
}
const auditTarget = (res, type, id, details) => { res.locals.audit = { type, id, details }; };
const needFound = (v, msg) => { if (!v) throw new HttpError(404, msg); return v; };

// ─── Tableau de bord ───────────────────────────────
adm("get", "/dashboard", "dashboard.view", null, async (_req, res) => {
  const [
    contests, cAll, cValidated, cPending, paid, pAll, pPending, fraud, flagged, openConv, activeTombolas, review, pendingWd
  ] = await Promise.all([
    supabase.from("contests").select("*").order("created_at", { ascending: false }),
    supabase.from("candidates").select("id", { count: "exact", head: true }),
    supabase.from("candidates").select("id", { count: "exact", head: true }).eq("statut", "validated"),
    supabase.from("candidates").select("id", { count: "exact", head: true }).eq("statut", "pending"),
    supabase.from("payments").select("montant, montant_confirme, quantite_votes, provider").eq("statut", "completed"),
    supabase.from("payments").select("id", { count: "exact", head: true }),
    supabase.from("payments").select("id", { count: "exact", head: true }).eq("statut", "pending"),
    supabase.from("fraud_logs").select("id", { count: "exact", head: true }),
    supabase.from("ip_sessions").select("id", { count: "exact", head: true }).eq("flagged", true),
    supabase.from("support_conversations").select("id", { count: "exact", head: true }).in("statut", ["pending", "in_progress"]),
    supabase.from("tombolas").select("id", { count: "exact", head: true }).eq("statut", "active"),
    supabase.from("payments").select("id", { count: "exact", head: true }).eq("needs_review", true),
    supabase.from("withdrawal_requests").select("id", { count: "exact", head: true }).eq("statut", "pending")
  ]);
  const payments = must(paid);
  const totalRevenue = sum(payments, p => p.montant_confirme ?? p.montant);
  const totalVotes = sum(payments, p => p.quantite_votes);
  const activeContest = (must(contests) || []).find(c => c.statut === "active") || null;
  const byProvider = {};
  payments.forEach(p => {
    const k = p.provider || "inconnu";
    byProvider[k] = byProvider[k] || { count: 0, revenue: 0 };
    byProvider[k].count++; byProvider[k].revenue += p.montant_confirme ?? p.montant;
  });
  const split = S.contests.defaultRewardSplit;
  return ok(res, { overview: {
    totalCandidates: cAll.count, validatedCandidates: cValidated.count, pendingCandidates: cPending.count,
    totalVotes, totalRevenue, totalPayments: pAll.count, pendingPayments: pPending.count,
    paymentsToReview: review.count || 0, pendingWithdrawals: pendingWd.count || 0,
    fraudAlerts: fraud.count, flaggedIPs: flagged.count, byProvider, activeContest,
    openConversations: openConv.count || 0, activeTombolas: activeTombolas.count || 0,
    rewards: activeContest ? {
      first:  Math.floor((totalRevenue * (activeContest.reward_1st ?? split[0])) / 100),
      second: Math.floor((totalRevenue * (activeContest.reward_2nd ?? split[1])) / 100),
      third:  Math.floor((totalRevenue * (activeContest.reward_3rd ?? split[2])) / 100)
    } : null
  } });
});

// ─── Concours ──────────────────────────────────────
function parseContestBody(b, current = null) {
  const out = {};
  const has = (k) => b[k] !== undefined;
  if (!current || has("titre"))       out.titre = cleanText(b.titre, { min: 3, max: 150, required: true, name: "titre" });
  if (!current || has("description")) out.description = cleanText(b.description, { max: 5000, name: "description" });
  if (!current || has("date_debut"))  out.date_debut = cleanDate(b.date_debut, "date_debut");
  if (!current || has("date_fin"))    out.date_fin = cleanDate(b.date_fin, "date_fin");
  if (!current && !has("prix_vote"))  out.prix_vote = S.votes.defaultPriceFcfa;
  if (has("prix_vote")) out.prix_vote = cleanInt(b.prix_vote, { min: 1, max: 1000000, name: "prix_vote" });
  if (has("statut"))    out.statut = pickEnum(b.statut, S.contests.statuses, "statut");
  const split = S.contests.defaultRewardSplit;
  if (!current || ["reward_1st", "reward_2nd", "reward_3rd"].some(has)) {
    const r = ["reward_1st", "reward_2nd", "reward_3rd"].map((k, i) =>
      cleanNumber(has(k) ? b[k] : (current ? current[k] : split[i]), { min: 0, max: 100, name: k }));
    if (Math.abs(r[0] + r[1] + r[2] - 100) > 1e-9) throw new HttpError(400, "La somme des récompenses doit être exactement 100%.");
    [out.reward_1st, out.reward_2nd, out.reward_3rd] = r;
  }
  const d1 = out.date_debut ?? current?.date_debut, d2 = out.date_fin ?? current?.date_fin;
  if (d1 && d2 && new Date(d1) >= new Date(d2)) throw new HttpError(400, "date_debut doit être antérieure à date_fin.");
  return out;
}

adm("get", "/contests", "contests.manage", null, async (_req, res) => {
  return ok(res, { contests: must(await supabase.from("contests").select("*").order("created_at", { ascending: false })) });
});
adm("post", "/contests", "contests.manage", "contest.create", async (req, res) => {
  const data = must(await supabase.from("contests").insert({ ...parseContestBody(req.body || {}), statut: "draft" }).select().single());
  auditTarget(res, "contest", data.id);
  return ok(res, { contest: data }, 201);
});
adm("patch", "/contests/:id", "contests.manage", "contest.update", async (req, res) => {
  const id = needUuid(req.params.id);
  const current = needFound(must(await supabase.from("contests").select("*").eq("id", id).maybeSingle()), "Concours introuvable.");
  const upd = parseContestBody(req.body || {}, current);
  if (!Object.keys(upd).length) throw new HttpError(400, "Aucun champ à mettre à jour.");
  const data = must(await supabase.from("contests").update(upd).eq("id", id).select().single());
  auditTarget(res, "contest", id, { changes: upd });
  return ok(res, { contest: data });
});
adm("delete", "/contests/:id", "contests.manage", "contest.delete", async (req, res) => {
  const id = needUuid(req.params.id);
  const c = needFound(must(await supabase.from("contests").select("statut").eq("id", id).maybeSingle()), "Concours introuvable.");
  if (c.statut === "active") throw new HttpError(400, "Impossible de supprimer un concours actif. Terminez-le d'abord.");
  const { count } = await supabase.from("payments").select("id", { count: "exact", head: true }).eq("contest_id", id).eq("statut", "completed");
  if (count > 0) throw new HttpError(409, "Ce concours a des paiements confirmés : il ne peut pas être supprimé (annulez-le).");
  const { error } = await supabase.from("contests").delete().eq("id", id);
  if (error) throw error;
  auditTarget(res, "contest", id);
  return ok(res, { message: "Concours supprimé." });
});

// ─── Candidats ─────────────────────────────────────
adm("get", "/candidates", "candidates.moderate", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("candidates").select("*, users(nom, email)", { count: "exact" })
    .order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.statut)     q = q.eq("statut", pickEnum(String(req.query.statut), S.candidacies.statuses, "statut"));
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { candidates: data, total: count, page, limit });
});

adm("post", "/candidates", "candidates.moderate", "candidate.create", uploadOne("photo"), handlePhotoUpload, async (req, res) => {
  const b = req.body || {};
  const nom = cleanText(b.nom, { min: S.candidacies.nameMin, max: S.candidacies.nameMax, required: true, name: "nom" });
  const pseudo = cleanText(b.pseudo, { min: S.candidacies.pseudoMin, max: S.candidacies.pseudoMax, name: "pseudo" });
  const contestId = needUuid(b.contest_id, "contest_id");
  let userId = null;
  if (b.user_id) {
    userId = needUuid(b.user_id, "user_id");
    needFound(must(await supabase.from("users").select("id").eq("id", userId).maybeSingle()), "Compte utilisateur introuvable.");
  }
  const slug = await uniqueSlug("candidates", pseudo || nom);
  const { data, error } = await supabase.from("candidates").insert({
    user_id: userId, nom, pseudo, contest_id: contestId, slug,
    phone: b.phone ? normalizePhone(b.phone) : null, email: b.email && isValidEmail(b.email) ? b.email : null,
    photo_url: req.uploadedPhotoUrl || null, bio: cleanText(b.bio, { max: S.candidacies.bioMax, name: "bio" }),
    reseaux: cleanSocial(b.reseaux), statut: "pending"
  }).select().single();
  if (error) {
    if (error.code === "23505") throw new HttpError(409, "Ce compte a déjà une candidature pour ce concours.");
    throw error;
  }
  auditTarget(res, "candidate", data.id);
  return ok(res, { candidate: data }, 201);
});

adm("patch", "/candidates/:id", "candidates.moderate", "candidate.update", uploadOne("photo"), handlePhotoUpload, async (req, res) => {
  const id = needUuid(req.params.id);
  const b = req.body || {};
  const upd = {};
  if (b.nom !== undefined)     upd.nom = cleanText(b.nom, { min: S.candidacies.nameMin, max: S.candidacies.nameMax, required: true, name: "nom" });
  if (b.pseudo !== undefined)  upd.pseudo = cleanText(b.pseudo, { min: S.candidacies.pseudoMin, max: S.candidacies.pseudoMax, name: "pseudo" });
  if (b.phone !== undefined)   upd.phone = b.phone ? normalizePhone(b.phone) : null;
  if (b.email !== undefined)   upd.email = b.email && isValidEmail(b.email) ? b.email : null;
  if (b.bio !== undefined)     upd.bio = cleanText(b.bio, { max: S.candidacies.bioMax, name: "bio" });
  if (b.reseaux !== undefined) upd.reseaux = cleanSocial(b.reseaux);
  if (b.statut !== undefined)  upd.statut = pickEnum(b.statut, S.candidacies.statuses, "statut");
  if (b.user_id !== undefined) {
    if (b.user_id === null || b.user_id === "") upd.user_id = null;
    else {
      upd.user_id = needUuid(b.user_id, "user_id");
      needFound(must(await supabase.from("users").select("id").eq("id", upd.user_id).maybeSingle()), "Compte utilisateur introuvable.");
    }
  }
  if (req.uploadedPhotoUrl) upd.photo_url = req.uploadedPhotoUrl;
  if (!Object.keys(upd).length) throw new HttpError(400, "Aucun champ à mettre à jour.");
  const { data, error } = await supabase.from("candidates").update(upd).eq("id", id).select().maybeSingle();
  if (error) {
    if (error.code === "23505") throw new HttpError(409, "Ce compte a déjà une candidature pour ce concours.");
    throw error;
  }
  needFound(data, "Candidat introuvable.");
  auditTarget(res, "candidate", id, { changes: Object.keys(upd) });
  return ok(res, { candidate: data });
});

const CANDIDACY_MESSAGES = {
  validated: ["Candidature validée 🎉", "Votre candidature est maintenant visible et ouverte au vote."],
  suspended: ["Candidature suspendue", "Votre candidature a été suspendue par l'équipe."],
  rejected:  ["Candidature refusée", "Votre candidature n'a pas été retenue."]
};
async function moderateCandidate(req, res, statut, reasonField) {
  const id = needUuid(req.params.id);
  const upd = { statut };
  if (reasonField) upd[reasonField] = cleanText(req.body?.reason, { max: 500, name: "reason" });
  if (statut === "validated") { upd.rejection_reason = null; upd.suspension_reason = null; }
  const c = needFound(must(await supabase.from("candidates").update(upd).eq("id", id).select("id, nom, user_id, statut").maybeSingle()), "Candidat introuvable.");
  auditTarget(res, "candidate", id, { statut });
  const [title, body] = CANDIDACY_MESSAGES[statut];
  await notify(c.user_id, `candidacy_${statut}`, title, upd[reasonField] ? `${body} Motif : ${upd[reasonField]}` : body, { candidate_id: id });
  return ok(res, { candidate: c });
}
adm("post", "/candidates/bulk-validate", "candidates.moderate", "candidate.bulk_validate", async (req, res) => {
  const { ids, contest_id } = req.body || {};
  let q = supabase.from("candidates").update({ statut: "validated" }).eq("statut", "pending");
  if (Array.isArray(ids) && ids.length) q = q.in("id", ids.slice(0, 500).map(i => needUuid(i, "id")));
  else if (contest_id) q = q.eq("contest_id", needUuid(contest_id, "contest_id"));
  else throw new HttpError(400, "ids[] ou contest_id requis.");
  const rows = must(await q.select("id, user_id"));
  rows.forEach(r => notify(r.user_id, "candidacy_validated", CANDIDACY_MESSAGES.validated[0], CANDIDACY_MESSAGES.validated[1], { candidate_id: r.id }));
  auditTarget(res, "candidate", null, { count: rows.length });
  return ok(res, { validated: rows.length, message: `${rows.length} candidat(s) validé(s).` });
});
adm("post", "/candidates/:id/validate", "candidates.moderate", "candidate.validate", (req, res) => moderateCandidate(req, res, "validated", null));
adm("post", "/candidates/:id/suspend",  "candidates.moderate", "candidate.suspend",  (req, res) => moderateCandidate(req, res, "suspended", "suspension_reason"));
adm("post", "/candidates/:id/reject",   "candidates.moderate", "candidate.reject",   (req, res) => moderateCandidate(req, res, "rejected", "rejection_reason"));
adm("delete", "/candidates/:id", "candidates.moderate", "candidate.delete", async (req, res) => {
  const id = needUuid(req.params.id);
  const { count } = await supabase.from("payments").select("id", { count: "exact", head: true }).eq("candidate_id", id).eq("statut", "completed");
  if (count > 0) throw new HttpError(409, "Ce candidat a des paiements confirmés : suspendez-le plutôt que de le supprimer.");
  const { error } = await supabase.from("candidates").delete().eq("id", id);
  if (error) throw error;
  auditTarget(res, "candidate", id);
  return ok(res, { message: "Candidat supprimé." });
});

// ─── Votes & paiements ─────────────────────────────
adm("get", "/votes", "payments.view", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("votes")
    .select("*, candidates(nom, pseudo), payments(voter_email, voter_name, voter_phone, montant, moyen_paiement, provider), users(nom, email)", { count: "exact" })
    .order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.contest_id)   q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  if (req.query.candidate_id) q = q.eq("candidate_id", needUuid(req.query.candidate_id, "candidate_id"));
  if (req.query.user_id)      q = q.eq("user_id", needUuid(req.query.user_id, "user_id"));
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { votes: data, total: count, page, limit });
});

adm("get", "/payments", "payments.view", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("payments").select("*, candidates(nom, pseudo), users(nom, email)", { count: "exact" })
    .order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.statut)     q = q.eq("statut", pickEnum(String(req.query.statut), S.payments.statuses, "statut"));
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  if (req.query.user_id)    q = q.eq("user_id", needUuid(req.query.user_id, "user_id"));
  if (req.query.provider)   q = q.eq("provider", cleanSearch(req.query.provider));
  if (req.query.needs_review === "true") q = q.eq("needs_review", true);
  const { data, error, count } = await q;
  if (error) throw error;
  // Le jeton fournisseur ne sort jamais du serveur
  return ok(res, { payments: data.map(({ payment_reference, payment_url, ...p }) => p), total: count, page, limit });
});

adm("post", "/payments/:id/verify", "payments.manage", "payment.verify", async (req, res) => {
  const id = needUuid(req.params.id);
  const p = needFound(must(await supabase.from("payments").select("*").eq("id", id).maybeSingle()), "Paiement introuvable.");
  if (p.statut === "completed") return ok(res, { alreadyProcessed: true });
  if (!p.payment_reference) throw new HttpError(400, "Ce paiement n'a jamais été initié chez le fournisseur.");
  let verified;
  try { verified = await fetchProviderStatus(p.payment_reference); }
  catch (e) { console.error("verify :", e.message); throw new HttpError(502, "Vérification auprès du fournisseur impossible."); }
  const result = await settlePayment("vote", p, verified);
  auditTarget(res, "payment", id, { provider_status: verified.status });
  return ok(res, { provider_status: verified.status, result });
});

// Décision manuelle exceptionnelle — permission dédiée + motif obligatoire
adm("post", "/payments/:id/force-verify", "payments.force", "payment.force", async (req, res) => {
  const id = needUuid(req.params.id);
  const force = pickEnum(req.body?.force_status, ["completed", "failed"], "force_status");
  const reason = cleanText(req.body?.reason, { min: 5, max: 500, required: true, name: "reason" });
  const p = needFound(must(await supabase.from("payments").select("*").eq("id", id).maybeSingle()), "Paiement introuvable.");
  if (p.statut === "completed") return ok(res, { alreadyProcessed: true });
  auditTarget(res, "payment", id, { force, reason });
  if (force === "completed") {
    const result = await settlePayment("vote", p, { status: "completed", transactionId: null }, { forced: true });
    return ok(res, { status: "completed", result, message: "Validation manuelle par un administrateur." });
  }
  const row = must(await supabase.from("payments").update({ statut: "failed", payment_raw_status: "forced_failed", needs_review: false, updated_at: nowIso() })
    .eq("id", id).in("statut", ["pending", "failed", "cancelled"]).select("id").maybeSingle());
  if (!row) throw new HttpError(409, "Le statut du paiement a changé entre-temps.");
  return ok(res, { status: "failed", message: "Paiement marqué comme échoué manuellement." });
});

// ─── Récompenses / retraits ────────────────────────
adm("get", "/rewards/:contestId/preview", "finance.view", null, async (req, res) => {
  return ok(res, await calculateContestRewards(needUuid(req.params.contestId, "contestId")));
});

adm("get", "/withdrawals", "withdrawals.manage", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("withdrawal_requests").select("*, candidates(nom, pseudo, photo_url), users(nom, email, mm_phone)", { count: "exact" })
    .order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.statut)     q = q.eq("statut", pickEnum(String(req.query.statut), S.withdrawals.statuses, "statut"));
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  const search = cleanSearch(req.query.search);
  if (search) q = q.or(`full_name.ilike.%${search}%,mobile_money_number.ilike.%${search}%`);
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { withdrawals: data, total: count, page, limit });
});
adm("get", "/withdrawals/:id", "withdrawals.manage", null, async (req, res) => {
  const w = needFound(must(await supabase.from("withdrawal_requests")
    .select("*, candidates(nom, pseudo, photo_url), contests(titre), users(nom, email, mm_phone)").eq("id", needUuid(req.params.id)).maybeSingle()), "Demande introuvable.");
  return ok(res, { withdrawal: w });
});
adm("patch", "/withdrawals/:id", "withdrawals.manage", "withdrawal.review", async (req, res) => {
  const id = needUuid(req.params.id);
  const statut = pickEnum(req.body?.statut, ["approved", "rejected"], "statut");
  const wd = needFound(must(await supabase.from("withdrawal_requests").select("id, user_id, amount, statut").eq("id", id).maybeSingle()), "Demande introuvable.");
  if (wd.user_id === req.auth.user.id) throw new HttpError(403, "Vous ne pouvez pas traiter votre propre demande de retrait.");
  const upd = { statut, updated_at: nowIso(), processed_by: req.auth.user.id };
  if (req.body?.admin_note !== undefined) upd.admin_note = cleanText(req.body.admin_note, { max: 500, name: "admin_note" });
  const row = must(await supabase.from("withdrawal_requests").update(upd).eq("id", id).eq("statut", "pending").select("*").maybeSingle());
  if (!row) throw new HttpError(409, `Cette demande est déjà au statut '${wd.statut}'.`);
  auditTarget(res, "withdrawal", id, { statut, amount: wd.amount, owner: wd.user_id });
  await notify(wd.user_id, `withdrawal_${statut}`, statut === "approved" ? "Retrait approuvé" : "Retrait refusé",
    statut === "approved" ? `Votre retrait de ${wd.amount} FCFA a été approuvé.` : `Votre demande de retrait de ${wd.amount} FCFA a été refusée.`, { withdrawal_id: id });
  return ok(res, { withdrawal: row });
});
adm("post", "/withdrawals/:id/mark-paid", "withdrawals.manage", "withdrawal.mark_paid", async (req, res) => {
  const id = needUuid(req.params.id);
  const wd = needFound(must(await supabase.from("withdrawal_requests").select("id, user_id, amount, statut").eq("id", id).maybeSingle()), "Demande introuvable.");
  if (wd.user_id === req.auth.user.id) throw new HttpError(403, "Vous ne pouvez pas traiter votre propre demande de retrait.");
  const row = must(await supabase.from("withdrawal_requests")
    .update({ statut: "paid", paid_at: nowIso(), updated_at: nowIso(), processed_by: req.auth.user.id })
    .eq("id", id).eq("statut", "approved").select("*").maybeSingle());
  if (!row) throw new HttpError(409, "Seule une demande approuvée peut être marquée comme payée.");
  await ledger({ user_id: wd.user_id, entry_type: "withdrawal_paid", direction: "out", amount: wd.amount,
    reference_type: "withdrawal", reference_id: id, meta: { processed_by: req.auth.user.id } });
  auditTarget(res, "withdrawal", id, { amount: wd.amount, owner: wd.user_id });
  await notify(wd.user_id, "withdrawal_paid", "Retrait payé", `Votre retrait de ${wd.amount} FCFA a été payé.`, { withdrawal_id: id });
  return ok(res, { withdrawal: row, message: "Demande marquée comme payée." });
});

// ─── Finance & réconciliation ──────────────────────
adm("get", "/finance/summary", "finance.view", null, async (req, res) => {
  let q = supabase.from("payments").select("montant, montant_confirme, quantite_votes, provider").eq("statut", "completed");
  const contestId = req.query.contest_id ? needUuid(req.query.contest_id, "contest_id") : null;
  if (contestId) q = q.eq("contest_id", contestId);
  const payments = must(await q);
  const totalRevenue = sum(payments, p => p.montant_confirme ?? p.montant);
  const byProvider = {};
  payments.forEach(p => {
    const k = p.provider || "inconnu";
    byProvider[k] = byProvider[k] || { count: 0, revenue: 0 };
    byProvider[k].count++; byProvider[k].revenue += p.montant_confirme ?? p.montant;
  });
  let rewards = null;
  if (contestId) {
    const c = must(await supabase.from("contests").select("reward_1st, reward_2nd, reward_3rd").eq("id", contestId).maybeSingle());
    if (c) rewards = {
      first: Math.floor((totalRevenue * c.reward_1st) / 100), second: Math.floor((totalRevenue * c.reward_2nd) / 100), third: Math.floor((totalRevenue * c.reward_3rd) / 100)
    };
  }
  const { data: tomb } = await supabase.from("tombola_participations").select("montant").eq("statut", "paid");
  return ok(res, { totalRevenue, totalVotes: sum(payments, p => p.quantite_votes), totalTx: payments.length,
    tombolaRevenue: sum(tomb, t => t.montant), rewards, byProvider });
});
adm("get", "/finance/ledger", "finance.view", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("financial_ledger").select("*", { count: "exact" }).order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.user_id)    q = q.eq("user_id", needUuid(req.query.user_id, "user_id"));
  if (req.query.entry_type) q = q.eq("entry_type", cleanSearch(req.query.entry_type));
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { entries: data, total: count, page, limit });
});
adm("post", "/finance/reconcile", "finance.manage", "finance.reconcile", async (_req, res) => {
  return ok(res, { summary: await runReconciliation() });
});

// ─── Statistiques ──────────────────────────────────
function bucketSeries(rows, field, granularity, valueOf) {
  const bucket = {};
  rows.forEach(r => {
    const key = granularity === "hour" ? `${r.created_at.slice(0, 13).replace("T", " ")}h` : r.created_at.slice(0, 10);
    bucket[key] = (bucket[key] || 0) + valueOf(r);
  });
  return Object.entries(bucket).map(([date, v]) => ({ date, [field]: v }));
}
adm("get", "/stats/votes-over-time", "dashboard.view", null, async (req, res) => {
  let q = supabase.from("votes").select("quantite, created_at");
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  const rows = must(await q.order("created_at", { ascending: true }));
  return ok(res, { series: bucketSeries(rows, "votes", req.query.granularity, r => r.quantite) });
});
adm("get", "/stats/revenue-over-time", "finance.view", null, async (req, res) => {
  let q = supabase.from("payments").select("montant, montant_confirme, created_at").eq("statut", "completed");
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  const rows = must(await q.order("created_at", { ascending: true }));
  return ok(res, { series: bucketSeries(rows, "revenue", req.query.granularity, r => r.montant_confirme ?? r.montant) });
});
adm("get", "/stats/top-voters", "dashboard.view", null, async (req, res) => {
  let q = supabase.from("payments").select("user_id, voter_email, voter_name, voter_phone, montant, quantite_votes").eq("statut", "completed");
  if (req.query.contest_id) q = q.eq("contest_id", needUuid(req.query.contest_id, "contest_id"));
  const by = {};
  must(await q).forEach(p => {
    const key = p.user_id || p.voter_phone || p.voter_email || "inconnu";
    by[key] = by[key] || { user_id: p.user_id, phone: p.voter_phone, email: p.voter_email, name: p.voter_name, votes: 0, spent: 0 };
    by[key].votes += p.quantite_votes; by[key].spent += p.montant;
  });
  const lim = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 20));
  return ok(res, { topVoters: Object.values(by).sort((a, b) => b.votes - a.votes).slice(0, lim) });
});
adm("get", "/stats/candidates", "dashboard.view", null, async (req, res) => {
  const cid = needUuid(req.query.contest_id, "contest_id");
  const candidates = must(await supabase.from("candidates").select("id, nom, pseudo, slug, photo_url, total_votes, statut")
    .eq("contest_id", cid).eq("statut", "validated").order("total_votes", { ascending: false }));
  const totalVotes = sum(candidates, c => c.total_votes);
  const pay = must(await supabase.from("payments").select("candidate_id, montant, montant_confirme").eq("contest_id", cid).eq("statut", "completed"));
  const revenue = {};
  pay.forEach(p => { revenue[p.candidate_id] = (revenue[p.candidate_id] || 0) + (p.montant_confirme ?? p.montant); });
  const wds = must(await supabase.from("withdrawal_requests").select("candidate_id, amount, statut").eq("contest_id", cid));
  const wmap = {};
  wds.forEach(w => { wmap[w.candidate_id] = w; });
  return ok(res, {
    candidates: candidates.map((c, i) => ({
      ...c, position: i + 1, percentage: totalVotes > 0 ? ((c.total_votes / totalVotes) * 100).toFixed(2) : "0.00",
      revenue: revenue[c.id] || 0, withdrawal: wmap[c.id] || null
    })), totalVotes
  });
});

// ─── Fraude ────────────────────────────────────────
adm("get", "/fraud", "fraud.manage", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  const [logs, flagged] = await Promise.all([
    supabase.from("fraud_logs").select("*", { count: "exact" }).order("created_at", { ascending: false }).range(offset, offset + limit - 1),
    supabase.from("ip_sessions").select("*").eq("flagged", true).order("vote_count", { ascending: false }).limit(100)
  ]);
  return ok(res, { logs: must(logs), total: logs.count, flaggedIPs: must(flagged), page, limit });
});
adm("post", "/fraud/unflag-ip", "fraud.manage", "fraud.unflag_ip", async (req, res) => {
  const ip = cleanText(req.body?.ip_address, { max: 64, required: true, name: "ip_address" });
  const { error } = await supabase.from("ip_sessions").update({ flagged: false, vote_count: 0 }).eq("ip_address", ip);
  if (error) throw error;
  auditTarget(res, "ip", ip);
  return ok(res, { message: `IP ${ip} débloquée.` });
});
adm("delete", "/fraud/logs", "fraud.manage", "fraud.purge_logs", async (req, res) => {
  const days = cleanInt(req.body?.older_than_days ?? S.fraud.retentionDays, { min: 7, max: 3650, name: "older_than_days" });
  const { error } = await supabase.from("fraud_logs").delete().lt("created_at", new Date(Date.now() - days * 86400000).toISOString());
  if (error) throw error;
  return ok(res, { message: `Logs antérieurs à ${days} jours supprimés.` });
});

// ─── Utilisateurs & sanctions ──────────────────────
adm("get", "/users", "users.view", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("users").select(USER_ADMIN_FIELDS, { count: "exact" }).order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.statut) q = q.eq("statut", pickEnum(String(req.query.statut), S.users.statuses, "statut"));
  const search = cleanSearch(req.query.search);
  if (search) q = q.or(`nom.ilike.%${search}%,email.ilike.%${search}%`);
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { users: data, total: count, page, limit });
});
adm("get", "/users/:id", "users.view", null, async (req, res) => {
  const id = needUuid(req.params.id);
  const user = needFound(must(await supabase.from("users").select(USER_ADMIN_FIELDS).eq("id", id).maybeSingle()), "Utilisateur introuvable.");
  const [p, c, w, s] = await Promise.all([
    supabase.from("payments").select("id", { count: "exact", head: true }).eq("user_id", id),
    supabase.from("candidates").select("id", { count: "exact", head: true }).eq("user_id", id),
    supabase.from("withdrawal_requests").select("id", { count: "exact", head: true }).eq("user_id", id),
    supabase.from("user_sessions").select("id", { count: "exact", head: true }).eq("user_id", id).is("revoked_at", null)
  ]);
  return ok(res, { user, counts: { payments: p.count, candidacies: c.count, withdrawals: w.count, active_sessions: s.count } });
});
adm("patch", "/users/:id", "users.moderate", "user.update", async (req, res) => {
  const id = needUuid(req.params.id);
  const target = needFound(must(await supabase.from("users").select("*").eq("id", id).maybeSingle()), "Utilisateur introuvable.");
  if (id !== req.auth.user.id) assertCanModerate(req.auth, target);
  const upd = {};
  if (req.body?.nom !== undefined) upd.nom = cleanText(req.body.nom, { min: 2, max: S.profile.nameMax, required: true, name: "nom" });
  if (!Object.keys(upd).length) throw new HttpError(400, "Aucun champ à mettre à jour (rôles : voir /admins).");
  const data = must(await supabase.from("users").update(upd).eq("id", id).select(USER_ADMIN_FIELDS).single());
  auditTarget(res, "user", id, { changes: upd });
  return ok(res, { user: data });
});
adm("delete", "/users/:id", "users.delete", "user.delete", async (req, res) => {
  const id = needUuid(req.params.id);
  const target = needFound(must(await supabase.from("users").select("*").eq("id", id).maybeSingle()), "Utilisateur introuvable.");
  assertCanModerate(req.auth, target);
  if (effectiveRole(target) !== ROLE_USER || target.role === ROLE_ADMIN) throw new HttpError(403, "Retirez d'abord les droits administrateur de ce compte.");
  const checks = await Promise.all(["payments", "withdrawal_requests", "tombola_participations", "financial_ledger"].map(t =>
    supabase.from(t).select("id", { count: "exact", head: true }).eq("user_id", id)));
  if (checks.some(c => (c.count || 0) > 0)) {
    throw new HttpError(409, "Ce compte a un historique financier : bannissez-le plutôt que de le supprimer.");
  }
  await revokeUserSessions(id, "account_deleted");
  const { error } = await supabase.from("users").delete().eq("id", id);
  if (error) throw error;
  auditTarget(res, "user", id, { email: target.email });
  return ok(res, { message: "Utilisateur supprimé." });
});

async function sanction(req, res, kind) {
  const id = needUuid(req.params.id);
  const reason = cleanText(req.body?.reason, { max: 500, name: "reason" });
  const user = needFound(must(await supabase.from("users").select("*").eq("id", id).maybeSingle()), "Utilisateur introuvable.");
  assertCanModerate(req.auth, user);
  const now = nowIso();
  let upd, row, message;

  if (kind === "ban") {
    if (user.statut === "banned") throw new HttpError(400, "Cet utilisateur est déjà banni.");
    upd = { statut: "banned", ban_reason: reason, banned_at: now, suspension_until: null, suspension_reason: null };
    row = { type: "ban", reason }; message = "Compte banni.";
  } else if (kind === "unban") {
    if (user.statut !== "banned") throw new HttpError(400, "Cet utilisateur n'est pas banni.");
    upd = { statut: "active", ban_reason: null, banned_at: null }; row = { type: "unban" }; message = "Compte débanni.";
  } else if (kind === "suspend") {
    if (user.statut === "banned") throw new HttpError(400, "Cet utilisateur est banni. Débannissez-le d'abord.");
    if (user.statut === "suspended") throw new HttpError(400, "Cet utilisateur est déjà suspendu.");
    const hours = cleanInt(req.body?.duration_hours ?? 24, { min: 1, max: 24 * 365, name: "duration_hours" });
    const until = new Date(Date.now() + hours * 3600000).toISOString();
    upd = { statut: "suspended", suspension_until: until, suspension_reason: reason };
    row = { type: "suspension", reason, duration_hours: hours, expires_at: until };
    message = `Compte suspendu jusqu'au ${new Date(until).toLocaleDateString("fr-FR")}.`;
  } else {
    if (user.statut !== "suspended") throw new HttpError(400, "Cet utilisateur n'est pas suspendu.");
    upd = { statut: "active", suspension_until: null, suspension_reason: null }; row = { type: "unsuspend" }; message = "Suspension levée.";
  }

  const data = must(await supabase.from("users").update(upd).eq("id", id).select(USER_ADMIN_FIELDS).single());
  if (kind === "ban" || kind === "suspend") await revokeUserSessions(id, kind === "ban" ? "banned" : "suspended"); // révocation immédiate
  await supabase.from("user_sanctions").insert({ user_id: id, applied_at: now, applied_by: req.auth.user.id, ...row });
  auditTarget(res, "user", id, { sanction: kind, reason });
  return ok(res, { user: data, message });
}
adm("post", "/users/:id/ban",       "users.moderate", "user.ban",       (req, res) => sanction(req, res, "ban"));
adm("post", "/users/:id/unban",     "users.moderate", "user.unban",     (req, res) => sanction(req, res, "unban"));
adm("post", "/users/:id/suspend",   "users.moderate", "user.suspend",   (req, res) => sanction(req, res, "suspend"));
adm("post", "/users/:id/unsuspend", "users.moderate", "user.unsuspend", (req, res) => sanction(req, res, "unsuspend"));
adm("get", "/users/:id/sanctions", "users.view", null, async (req, res) => {
  const data = must(await supabase.from("user_sanctions").select("*").eq("user_id", needUuid(req.params.id)).order("applied_at", { ascending: false }));
  return ok(res, { sanctions: data });
});

adm("get", "/users/:id/sessions", "sessions.manage", null, async (req, res) => {
  const data = must(await supabase.from("user_sessions").select("id, device_label, ip_address, created_at, last_seen_at, expires_at")
    .eq("user_id", needUuid(req.params.id)).is("revoked_at", null).order("last_seen_at", { ascending: false }));
  return ok(res, { sessions: data });
});
adm("delete", "/users/:id/sessions", "sessions.manage", "user.revoke_sessions", async (req, res) => {
  const id = needUuid(req.params.id);
  const target = needFound(must(await supabase.from("users").select("*").eq("id", id).maybeSingle()), "Utilisateur introuvable.");
  if (id !== req.auth.user.id) assertCanModerate(req.auth, target);
  const n = await revokeUserSessions(id, "admin_revoked");
  auditTarget(res, "user", id, { revoked: n });
  return ok(res, { revoked: n });
});

adm("post", "/users/:id/avatar", "users.moderate", "user.avatar_set", uploadOne("photo"), async (req, res) => {
  if (!req.file) throw new HttpError(400, 'Aucun fichier reçu (champ attendu : "photo").');
  const id = needUuid(req.params.id);
  const url = await uploadPhotoToHost(req.file);
  const u = needFound(must(await supabase.from("users").update({ avatar_url: url }).eq("id", id).select("id, nom, avatar_url").maybeSingle()), "Utilisateur introuvable.");
  auditTarget(res, "user", id);
  return ok(res, { user: u, message: "Photo de profil mise à jour." });
});
adm("delete", "/users/:id/avatar", "users.moderate", "user.avatar_clear", async (req, res) => {
  const id = needUuid(req.params.id);
  const u = needFound(must(await supabase.from("users").update({ avatar_url: null }).eq("id", id).select("id, nom, avatar_url").maybeSingle()), "Utilisateur introuvable.");
  auditTarget(res, "user", id);
  return ok(res, { user: u, message: "Photo de profil supprimée." });
});

// ─── Gestion des administrateurs (superadmin uniquement) ───
adm("get", "/permissions", null, null, requireSuperAdmin, async (_req, res) => ok(res, { permissions: PERMISSIONS }));
adm("get", "/admins", null, null, requireSuperAdmin, async (_req, res) => {
  const data = must(await supabase.from("users").select(USER_ADMIN_FIELDS).in("role", [ROLE_ADMIN, ROLE_SUPER]).order("created_at", { ascending: true }));
  return ok(res, { admins: data.map(u => ({ ...u, role: effectiveRole(u) === ROLE_USER ? u.role : effectiveRole(u) })) });
});
adm("put", "/admins/:userId", null, "admin.grant", requireSuperAdmin, async (req, res) => {
  const id = needUuid(req.params.userId, "userId");
  const perms = req.body?.permissions;
  if (!Array.isArray(perms) || perms.some(p => !PERMISSIONS.includes(p))) throw new HttpError(400, "permissions invalide.", { allowed: PERMISSIONS });
  const target = needFound(must(await supabase.from("users").select("*").eq("id", id).maybeSingle()), "Utilisateur introuvable.");
  if (effectiveRole(target) === ROLE_SUPER) throw new HttpError(403, "Le superadministrateur ne peut pas être modifié.");
  if (!target.google_id) throw new HttpError(400, "Ce compte ne s'est jamais connecté via Google.");
  if (target.statut !== "active") throw new HttpError(400, "Le compte doit être actif.");
  const data = must(await supabase.from("users").update({ role: ROLE_ADMIN, permissions: [...new Set(perms)] }).eq("id", id).select(USER_ADMIN_FIELDS).single());
  auditTarget(res, "user", id, { permissions: perms });
  await notify(id, "admin_role", "Droits d'administration mis à jour", "Vos permissions d'administration ont été modifiées.", {});
  return ok(res, { admin: data });
});
adm("delete", "/admins/:userId", null, "admin.revoke", requireSuperAdmin, async (req, res) => {
  const id = needUuid(req.params.userId, "userId");
  const target = needFound(must(await supabase.from("users").select("*").eq("id", id).maybeSingle()), "Utilisateur introuvable.");
  if (effectiveRole(target) === ROLE_SUPER) throw new HttpError(403, "Le superadministrateur ne peut pas être rétrogradé.");
  const data = must(await supabase.from("users").update({ role: ROLE_USER, permissions: [] }).eq("id", id).select(USER_ADMIN_FIELDS).single());
  adminIo.in(`user:${id}`).disconnectSockets(true);
  auditTarget(res, "user", id);
  return ok(res, { user: data, message: "Droits d'administration retirés." });
});

// ─── Journal d'audit ───────────────────────────────
adm("get", "/audit-log", "audit.view", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("admin_audit_log").select("*", { count: "exact" }).order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.admin_id) q = q.eq("admin_id", needUuid(req.query.admin_id, "admin_id"));
  if (req.query.action)   q = q.eq("action", cleanSearch(req.query.action));
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { entries: data, total: count, page, limit });
});

// ─── Bannissement IP ───────────────────────────────
adm("get", "/ip-bans", "ipbans.manage", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("ip_bans").select("*", { count: "exact" }).order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.active !== undefined) q = q.eq("active", req.query.active === "true");
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { ip_bans: data, total: count, page, limit });
});
adm("post", "/ip-bans", "ipbans.manage", "ipban.add", async (req, res) => {
  const ip = cleanText(req.body?.ip_address, { max: 64, required: true, name: "ip_address" });
  const reason = cleanText(req.body?.reason, { max: 300, name: "reason" });
  if (ip === clientIP(req)) throw new HttpError(400, "Vous ne pouvez pas bannir votre propre adresse IP.");
  const existing = must(await supabase.from("ip_bans").select("id, active").eq("ip_address", ip).maybeSingle());
  if (existing?.active) throw new HttpError(400, "Cette IP est déjà bannie.");
  const data = existing
    ? must(await supabase.from("ip_bans").update({ active: true, reason, updated_at: nowIso() }).eq("id", existing.id).select().single())
    : must(await supabase.from("ip_bans").insert({ ip_address: ip, reason, active: true }).select().single());
  ipBans.set(ip, reason || "");
  auditTarget(res, "ip", ip, { reason });
  return ok(res, { ip_ban: data, message: `IP ${ip} bannie.` }, 201);
});
adm("delete", "/ip-bans/:ip", "ipbans.manage", "ipban.remove", async (req, res) => {
  const ip = cleanText(decodeURIComponent(req.params.ip), { max: 64, required: true, name: "ip" });
  needFound(must(await supabase.from("ip_bans").select("id").eq("ip_address", ip).maybeSingle()), "Cette IP n'est pas bannie.");
  const { error } = await supabase.from("ip_bans").update({ active: false, updated_at: nowIso() }).eq("ip_address", ip);
  if (error) throw error;
  ipBans.delete(ip);
  auditTarget(res, "ip", ip);
  return ok(res, { message: `IP ${ip} débannie.` });
});

// ─── Support (admin) ───────────────────────────────
adm("get", "/support/conversations", "support.manage", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("support_conversations")
    .select("id, sujet, statut, ip_address, last_message_at, created_at, user_id, users(nom, email, avatar_url)", { count: "exact" })
    .order("last_message_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.statut) q = q.eq("statut", pickEnum(String(req.query.statut), S.support.statuses, "statut"));
  const search = cleanSearch(req.query.search);
  if (search) q = q.ilike("sujet", `%${search}%`);
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { conversations: data, total: count, page, limit });
});
adm("get", "/support/conversations/:id", "support.manage", null, async (req, res) => {
  const id = needUuid(req.params.id);
  const conv = needFound(must(await supabase.from("support_conversations").select("*, users(nom, email, avatar_url, statut)").eq("id", id).maybeSingle()), "Conversation introuvable.");
  const messages = must(await supabase.from("support_messages").select("id, sender_type, content, message_type, image_url, created_at")
    .eq("conversation_id", id).order("created_at", { ascending: true }));
  return ok(res, { conversation: conv, messages });
});
adm("post", "/support/conversations/:id/close", "support.manage", "support.conversation.close", async (req, res) => {
  const c = needFound(await setConversationStatus(needUuid(req.params.id), "closed"), "Conversation introuvable.");
  auditTarget(res, "support_conversation", c.id);
  return ok(res, { conversation: c, message: "Conversation fermée." });
});
adm("post", "/support/conversations/:id/reopen", "support.manage", "support.conversation.reopen", async (req, res) => {
  const c = needFound(await setConversationStatus(needUuid(req.params.id), "in_progress"), "Conversation introuvable.");
  auditTarget(res, "support_conversation", c.id);
  return ok(res, { conversation: c, message: "Conversation réouverte." });
});
adm("delete", "/support/conversations/:id", "support.manage", "support.conversation.delete", async (req, res) => {
  const id = needUuid(req.params.id);
  await supabase.from("support_messages").delete().eq("conversation_id", id);
  const { error } = await supabase.from("support_conversations").delete().eq("id", id);
  if (error) throw error;
  auditTarget(res, "support_conversation", id);
  return ok(res, { message: "Conversation supprimée." });
});
adm("post", "/support/conversations/:id/reply", "support.manage", "support.reply", uploadOne("photo"), async (req, res) => {
  const id = needUuid(req.params.id);
  const content = cleanText(req.body?.content, { max: S.support.maxMessageLength, name: "content" });
  if (!content && !req.file) throw new HttpError(400, "content ou une image est requis.");
  const conv = needFound(must(await supabase.from("support_conversations").select("id, user_id, statut").eq("id", id).maybeSingle()), "Conversation introuvable.");
  if (conv.statut === "closed") throw new HttpError(400, "Cette conversation est fermée.");
  const imageUrl = req.file ? await uploadPhotoToHost(req.file) : null;
  const msg = await postSupportMessage({ conversationId: id, senderType: "admin", senderId: req.auth.user.id, content, imageUrl });
  await notify(conv.user_id, "support_reply", "Nouvelle réponse du support", (content || "Image reçue").slice(0, 140), { conversation_id: id });
  auditTarget(res, "support_conversation", id);
  return ok(res, { message: msg }, 201);
});

// ─── Tombolas (admin) ──────────────────────────────
function parseTombolaBody(b, partial) {
  const out = {};
  const has = (k) => b[k] !== undefined;
  if (!partial || has("titre"))       out.titre = cleanText(b.titre, { min: 3, max: 150, required: true, name: "titre" });
  if (!partial || has("description")) out.description = cleanText(b.description, { max: 5000, name: "description" });
  if (!partial || has("date_debut"))  out.date_debut = cleanDate(b.date_debut, "date_debut");
  if (!partial || has("date_fin"))    out.date_fin = cleanDate(b.date_fin, "date_fin");
  if (!partial || has("prix_ticket")) out.prix_ticket = cleanNumber(b.prix_ticket, { min: 1, max: 10000000, name: "prix_ticket" });
  if (!partial || has("max_gagnants")) out.max_gagnants = cleanInt(b.max_gagnants ?? 1, { min: 1, max: 1000, name: "max_gagnants" });
  if (has("max_tickets_par_user")) out.max_tickets_par_user = b.max_tickets_par_user ? cleanInt(b.max_tickets_par_user, { min: 1, max: 100000, name: "max_tickets_par_user" }) : null;
  if (has("reglement")) out.reglement = cleanText(b.reglement, { max: 10000, name: "reglement" });
  for (const k of ["contact_whatsapp", "contact_email", "contact_nom", "contact_horaires", "contact_instructions"]) {
    if (has(k)) out[k] = cleanText(b[k], { max: 500, name: k });
  }
  if (partial && has("statut")) out.statut = pickEnum(b.statut, S.tombolas.statuses, "statut");
  if (out.date_debut && out.date_fin && new Date(out.date_debut) >= new Date(out.date_fin)) {
    throw new HttpError(400, "date_debut doit être antérieure à date_fin.");
  }
  return out;
}

adm("get", "/tombolas", "tombolas.manage", null, async (req, res) => {
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("tombolas").select("*", { count: "exact" }).order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.statut) q = q.eq("statut", pickEnum(String(req.query.statut), S.tombolas.statuses, "statut"));
  const { data, error, count } = await q;
  if (error) throw error;
  return ok(res, { tombolas: data, total: count, page, limit });
});
adm("post", "/tombolas", "tombolas.manage", "tombola.create", async (req, res) => {
  const data = must(await supabase.from("tombolas").insert({ ...parseTombolaBody(req.body || {}, false), statut: "draft", tirage_effectue: false }).select().single());
  auditTarget(res, "tombola", data.id);
  return ok(res, { tombola: data }, 201);
});
adm("patch", "/tombolas/:id", "tombolas.manage", "tombola.update", async (req, res) => {
  const id = needUuid(req.params.id);
  const upd = parseTombolaBody(req.body || {}, true);
  if (!Object.keys(upd).length) throw new HttpError(400, "Aucun champ à mettre à jour.");
  const data = needFound(must(await supabase.from("tombolas").update(upd).eq("id", id).select().maybeSingle()), "Tombola introuvable.");
  auditTarget(res, "tombola", id, { changes: Object.keys(upd) });
  return ok(res, { tombola: data });
});
adm("delete", "/tombolas/:id", "tombolas.manage", "tombola.delete", async (req, res) => {
  const id = needUuid(req.params.id);
  const t = needFound(must(await supabase.from("tombolas").select("statut").eq("id", id).maybeSingle()), "Tombola introuvable.");
  if (t.statut === "active") throw new HttpError(400, "Impossible de supprimer une tombola active. Terminez-la d'abord.");
  const { count } = await supabase.from("tombola_participations").select("id", { count: "exact", head: true }).eq("tombola_id", id).eq("statut", "paid");
  if (count > 0) throw new HttpError(409, "Cette tombola a des tickets payés : annulez-la plutôt que de la supprimer.");
  await supabase.from("tombola_lots").delete().eq("tombola_id", id);
  await supabase.from("tombola_participations").delete().eq("tombola_id", id);
  await supabase.from("tombola_gagnants").delete().eq("tombola_id", id);
  const { error } = await supabase.from("tombolas").delete().eq("id", id);
  if (error) throw error;
  auditTarget(res, "tombola", id);
  return ok(res, { message: "Tombola supprimée." });
});

adm("get", "/tombolas/:id/lots", "tombolas.manage", null, async (req, res) => {
  return ok(res, { lots: must(await supabase.from("tombola_lots").select("*").eq("tombola_id", needUuid(req.params.id)).order("created_at")) });
});
adm("post", "/tombolas/:id/lots", "tombolas.manage", "tombola.lot_create", uploadMany("images", 10), async (req, res) => {
  const id = needUuid(req.params.id);
  const nom = cleanText(req.body?.nom, { min: 2, max: 150, required: true, name: "nom" });
  const images = req.files?.length ? await Promise.all(req.files.map(uploadPhotoToHost)) : [];
  const data = must(await supabase.from("tombola_lots").insert({
    tombola_id: id, nom, description: cleanText(req.body?.description, { max: 2000, name: "description" }),
    valeur_estimee: req.body?.valeur_estimee ? cleanNumber(req.body.valeur_estimee, { min: 0, name: "valeur_estimee" }) : null, images
  }).select().single());
  auditTarget(res, "tombola_lot", data.id);
  return ok(res, { lot: data }, 201);
});
adm("patch", "/tombolas/:id/lots/:lotId", "tombolas.manage", "tombola.lot_update", uploadMany("images", 10), async (req, res) => {
  const b = req.body || {};
  const upd = {};
  if (b.nom !== undefined)         upd.nom = cleanText(b.nom, { min: 2, max: 150, required: true, name: "nom" });
  if (b.description !== undefined) upd.description = cleanText(b.description, { max: 2000, name: "description" });
  if (b.valeur_estimee !== undefined) upd.valeur_estimee = b.valeur_estimee ? cleanNumber(b.valeur_estimee, { min: 0, name: "valeur_estimee" }) : null;
  if (req.files?.length) upd.images = await Promise.all(req.files.map(uploadPhotoToHost));
  if (!Object.keys(upd).length) throw new HttpError(400, "Aucun champ à mettre à jour.");
  const data = needFound(must(await supabase.from("tombola_lots").update(upd)
    .eq("id", needUuid(req.params.lotId, "lotId")).eq("tombola_id", needUuid(req.params.id)).select().maybeSingle()), "Lot introuvable.");
  auditTarget(res, "tombola_lot", data.id);
  return ok(res, { lot: data });
});
adm("delete", "/tombolas/:id/lots/:lotId", "tombolas.manage", "tombola.lot_delete", async (req, res) => {
  const { error } = await supabase.from("tombola_lots").delete().eq("id", needUuid(req.params.lotId, "lotId")).eq("tombola_id", needUuid(req.params.id));
  if (error) throw error;
  auditTarget(res, "tombola_lot", req.params.lotId);
  return ok(res, { message: "Lot supprimé." });
});

adm("get", "/tombolas/:id/participations", "tombolas.manage", null, async (req, res) => {
  const id = needUuid(req.params.id);
  const { offset, limit, page } = paginate(req.query.page, req.query.limit);
  let q = supabase.from("tombola_participations").select("*, users(nom, email, avatar_url)", { count: "exact" })
    .eq("tombola_id", id).order("created_at", { ascending: false }).range(offset, offset + limit - 1);
  if (req.query.statut) q = q.eq("statut", pickEnum(String(req.query.statut), S.tombolas.participationStatuses, "statut"));
  const { data, error, count } = await q;
  if (error) throw error;
  const { data: paid } = await supabase.from("tombola_participations").select("quantite_tickets").eq("tombola_id", id).eq("statut", "paid");
  return ok(res, { participations: data.map(({ payment_reference, payment_url, ...p }) => p), total: count, totalTickets: sum(paid, p => p.quantite_tickets), page, limit });
});
adm("post", "/tombolas/:id/participations/:participationId/validate", "payments.force", "tombola.participation_force", async (req, res) => {
  const reason = cleanText(req.body?.reason, { min: 5, max: 500, required: true, name: "reason" });
  const part = needFound(must(await supabase.from("tombola_participations").select("*")
    .eq("id", needUuid(req.params.participationId, "participationId")).eq("tombola_id", needUuid(req.params.id)).maybeSingle()), "Participation introuvable.");
  auditTarget(res, "tombola_participation", part.id, { reason });
  const result = await settlePayment("tombola", part, { status: "completed", transactionId: null }, { forced: true });
  return ok(res, { result, message: "Participation validée manuellement." });
});

adm("post", "/tombolas/:id/tirage", "tombolas.manage", "tombola.draw", async (req, res) => {
  const id = needUuid(req.params.id);
  const allowMultiple = req.body?.allow_multiple_wins === true;
  const t = needFound(must(await supabase.from("tombolas").select("*").eq("id", id).maybeSingle()), "Tombola introuvable.");
  if (t.tirage_effectue) throw new HttpError(409, "Le tirage a déjà été effectué pour cette tombola.");
  if (!["finished", "active"].includes(t.statut)) throw new HttpError(400, "La tombola doit être active ou terminée pour effectuer le tirage.");

  const parts = must(await supabase.from("tombola_participations").select("user_id, quantite_tickets").eq("tombola_id", id).eq("statut", "paid"));
  if (!parts.length) throw new HttpError(400, "Aucun participant pour cette tombola.");
  const lots = must(await supabase.from("tombola_lots").select("id").eq("tombola_id", id).order("created_at", { ascending: true }));
  if (!lots.length) throw new HttpError(400, "Aucun lot défini pour cette tombola.");

  // Verrou atomique : un seul tirage possible
  const claimed = must(await supabase.from("tombolas").update({ tirage_effectue: true, statut: "finished" })
    .eq("id", id).eq("tirage_effectue", false).select("id").maybeSingle());
  if (!claimed) throw new HttpError(409, "Le tirage vient d'être effectué.");

  try {
    let pool = [];
    parts.forEach(p => { for (let i = 0; i < p.quantite_tickets; i++) pool.push(p.user_id); });
    const max = Math.min(t.max_gagnants, lots.length, pool.length);
    const winners = [];
    for (let rang = 1; rang <= max && pool.length; rang++) {
      const winner = pool[crypto.randomInt(pool.length)];
      winners.push({ tombola_id: id, tombola_lot_id: lots[rang - 1].id, user_id: winner, rang });
      if (!allowMultiple) pool = pool.filter(u => u !== winner);
    }
    if (!winners.length) throw new Error("Aucun gagnant désigné.");
    const inserted = must(await supabase.from("tombola_gagnants").insert(winners).select());
    inserted.forEach(w => notify(w.user_id, "tombola_win", "Vous avez gagné à la tombola ! 🎉",
      `Félicitations, vous êtes classé n°${w.rang} de « ${t.titre} ». Consultez vos gains.`, { tombola_id: id, gagnant_id: w.id }));
    auditTarget(res, "tombola", id, { winners: inserted.length });
    return ok(res, { gagnants: inserted, message: `Tirage effectué. ${inserted.length} gagnant(s) désigné(s).` });
  } catch (e) {
    await supabase.from("tombolas").update({ tirage_effectue: false, statut: t.statut }).eq("id", id);
    throw e;
  }
});

adm("get", "/tombolas/:id/gagnants", "tombolas.manage", null, async (req, res) => {
  const data = must(await supabase.from("tombola_gagnants")
    .select("*, users(nom, email, avatar_url), tombola_lots(nom, description, images, valeur_estimee), tombolas(contact_whatsapp, contact_email, contact_nom, contact_horaires, contact_instructions)")
    .eq("tombola_id", needUuid(req.params.id)).order("rang", { ascending: true }));
  return ok(res, { gagnants: data });
});

// ─── Maintenance ───────────────────────────────────
adm("post", "/maintenance/recalculate-votes", "maintenance.run", "maintenance.recalculate_votes", async (_req, res) => {
  const { data, error } = await supabase.rpc("reconcile_financials");
  if (error) throw error;
  return ok(res, { result: data, message: "Votes et grand livre recalculés avec succès." });
});
adm("post", "/maintenance/sweep-pending-payments", "maintenance.run", "maintenance.sweep_payments", async (_req, res) => {
  return ok(res, { summary: await runReconciliation(), message: "Paiements en attente vérifiés auprès du fournisseur." });
});

// ─── Export CSV ────────────────────────────────────
adm("get", "/export/votes-csv", "export.data", "votes.export", async (req, res) => {
  const cid = needUuid(req.query.contest_id, "contest_id");
  const data = must(await supabase.from("votes")
    .select("id, user_id, voter_email, voter_phone, quantite, ip_address, created_at, candidates(nom, pseudo), payments(montant, moyen_paiement, provider, voter_name)")
    .eq("contest_id", cid).order("created_at", { ascending: false }).limit(50000));
  const header = ["id", "user_id", "candidate_nom", "candidate_pseudo", "voter_name", "voter_email", "voter_phone", "quantite", "montant", "provider", "ip_address", "created_at"].join(",");
  const rows = data.map(v => [v.id, v.user_id, v.candidates?.nom, v.candidates?.pseudo, v.payments?.voter_name, v.voter_email, v.voter_phone,
    v.quantite, v.payments?.montant, v.payments?.provider, v.ip_address, v.created_at].map(csvCell).join(","));
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="votes_${cid}_${Date.now()}.csv"`);
  return res.status(200).send([header, ...rows].join("\n"));
});

app.use("/api/admin", adminRouter);

// =====================================================
//  ERREURS
// =====================================================
app.use((_req, res) => fail(res, "Route introuvable.", 404));
app.use((err, req, res, _next) => {
  if (err && err.type === "entity.parse.failed") return fail(res, "Corps de requête JSON invalide.", 400);
  if (err && err.type === "entity.too.large")    return fail(res, "Requête trop volumineuse.", 413);
  handleError(err, req, res);
});

// =====================================================
//  DÉMARRAGE
// =====================================================
async function checkSchema() {
  const bad = [];
  for (const t of ["user_sessions", "user_phone_history", "notifications", "admin_audit_log", "payment_events", "financial_ledger"]) {
    const { error } = await supabase.from(t).select("id").limit(1);
    if (error) bad.push(`${t} (${error.message})`);
  }
  const { error: ue } = await supabase.from("users").select("google_id, mm_phone, mm_network, permissions").limit(1);
  if (ue) bad.push(`users (${ue.message})`);
  if (bad.length) {
    console.error("❌  Schéma Supabase incomplet : " + bad.join(" | "));
    console.error("    → Exécutez le fichier `schema.sql` dans l éditeur SQL de Supabase, avec une clé service_role.");
  }
}

server.listen(S.server.port, async () => {
  console.log(`\n🚀 ${S.app.name} v${S.app.version} — port ${S.server.port}`);
  console.log(`   Auth : Google OAuth + sessions cookie HttpOnly | Socket.IO : /user, /user-support, /admin-support`);
  await checkSchema();
  await refreshIpBans();
  setInterval(refreshIpBans, 60000).unref();
  if (S.payments.reconciliation.enabled) {
    const run = () => runReconciliation().catch(e => console.error("Réconciliation :", e.message));
    setTimeout(run, 30000).unref();
    setInterval(run, S.payments.reconciliation.intervalMinutes * 60000).unref();
  }
});

function shutdown(signal) {
  console.log(`📴 ${signal} reçu — arrêt gracieux...`);
  server.close(() => { console.log("✅ Serveur arrêté."); process.exit(0); });
  setTimeout(() => process.exit(0), 10000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT",  () => shutdown("SIGINT"));
process.on("unhandledRejection", (reason) => console.error("🔴 unhandledRejection :", reason));
process.on("uncaughtException", (err) => { console.error("🔴 uncaughtException :", err); process.exit(1); });

module.exports = app;
