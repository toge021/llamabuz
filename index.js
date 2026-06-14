"use strict";

const express          = require("express");
const { createClient } = require("@supabase/supabase-js");
const axios            = require("axios");
const cors             = require("cors");
const helmet           = require("helmet");
const morgan           = require("morgan");
const rateLimit        = require("express-rate-limit");
const { v4: uuidv4 }   = require("uuid");
require("dotenv").config();

// Configuration
const PORT                = process.env.PORT               || 3000;
const SUPABASE_URL         = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_KEY = process.env.SUPABASE_SERVICE_KEY;
const ADMIN_SECRET         = process.env.ADMIN_SECRET;
const VOTE_PRICE_FCFA      = parseInt(process.env.VOTE_PRICE_FCFA || "100", 10);
const BASE_URL             = process.env.BASE_URL           || `http://localhost:${PORT}`;
const NODE_ENV             = process.env.NODE_ENV           || "development";
const CORS_ORIGINS         = process.env.CORS_ORIGINS
  ? process.env.CORS_ORIGINS.split(",").map(s => s.trim())
  : ["*"];

// SingPay
const SINGPAY_BASE_URL    = process.env.SINGPAY_BASE_URL  || "https://gateway.singpay.ga/v1";
// Wallet IDs
const SINGPAY_PORTEFEUILLE = process.env.SINGPAY_PORTEFEUILLE;
const SINGPAY_DISBURSEMENT = process.env.SINGPAY_DISBURSEMENT || null;

// Validation des variables d'environnement ─
const MISSING = [];
if (!SUPABASE_URL)          MISSING.push("SUPABASE_URL");
if (!SUPABASE_SERVICE_KEY)  MISSING.push("SUPABASE_SERVICE_KEY");
if (!ADMIN_SECRET)          MISSING.push("ADMIN_SECRET");
if (!SINGPAY_PORTEFEUILLE)  console.warn("⚠️  SINGPAY_PORTEFEUILLE non défini — paiements désactivés.");
if (MISSING.length) {
  console.error(`❌  Variables d'environnement requises manquantes : ${MISSING.join(", ")}`);
  process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY, {
  auth: { persistSession: false }
});

// Express
const app = express();
app.set("trust proxy", 1);

app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors({
  origin:         CORS_ORIGINS.includes("*") ? "*" : CORS_ORIGINS,
  methods:        ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization", "x-admin-secret"]
}));
app.use(morgan(NODE_ENV === "production" ? "combined" : "dev"));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));

// Rate limiters
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 300,
  standardHeaders: true, legacyHeaders: false,
  message: { success: false, message: "Trop de requêtes. Réessayez dans 15 minutes." }
});
const voteLimiter = rateLimit({
  windowMs: 5 * 60 * 1000, max: 25,
  message: { success: false, message: "Trop de tentatives de vote. Patientez 5 minutes." }
});
const candidateLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, max: 10,
  message: { success: false, message: "Trop d'inscriptions depuis cette IP. Réessayez dans 1 heure." }
});
const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 500,
  message: { success: false, message: "Trop de requêtes admin." }
});

app.use(generalLimiter);

// Utilitaires
function slugify(text) {
  return String(text).toLowerCase()
    .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "");
}

function getClientIP(req) {
  return req.headers["x-forwarded-for"]?.split(",")[0]?.trim()
    || req.headers["x-real-ip"]
    || req.socket?.remoteAddress
    || "unknown";
}

function ok(res, data = {}, statusCode = 200) {
  return res.status(statusCode).json({ success: true, ...data });
}

function fail(res, message = "Erreur interne", statusCode = 400, extra = {}) {
  return res.status(statusCode).json({ success: false, message, ...extra });
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isValidPhone(phone) {
  return /^\+?[0-9]{8,15}$/.test(String(phone).replace(/\s/g, ""));
}

function paginate(page = 1, limit = 50) {
  const p = Math.max(1, parseInt(page));
  const l = Math.min(200, Math.max(1, parseInt(limit)));
  return { offset: (p - 1) * l, limit: l, page: p };
}

function detectNetwork(phone) {
  const clean = String(phone).replace(/[\s\-\+]/g, "");
  const local = clean.startsWith("241") ? clean.slice(3) : clean;

  if (/^(074|077|076|075|066|065)/.test(local)) return "airtel";
  if (/^(060|061|062|063|064|068|069)/.test(local)) return "moov";
  // Détection par longueur et premiers chiffres
  if (/^07/.test(local)) return "airtel";
  if (/^06/.test(local)) return "moov";
  return null; // réseau inconnu
}

async function logFraud(type, description, ip, email, payload = {}) {
  try {
    await supabase.from("fraud_logs").insert({
      type, description, ip_address: ip,
      voter_email: email || null, payload
    });
  } catch (_) { /* non-bloquant */ }
}

const IP_WINDOW_MIN    = 60;
const IP_MAX_VOTES_WIN = 150;

async function checkAndUpdateIPSession(ip, email) {
  const { data: existing } = await supabase
    .from("ip_sessions").select("*").eq("ip_address", ip).maybeSingle();

  const now = new Date();

  if (existing) {
    const diffMin  = (now - new Date(existing.last_seen)) / 60000;
    const newCount = diffMin > IP_WINDOW_MIN ? 1 : existing.vote_count + 1;
    const flagged  = newCount > IP_MAX_VOTES_WIN;

    await supabase.from("ip_sessions").update({
      last_seen: now.toISOString(), vote_count: newCount,
      voter_email: email || existing.voter_email, flagged
    }).eq("ip_address", ip);

    if (flagged && !existing.flagged) {
      await logFraud("IP_RATE_EXCEEDED", `IP ${ip} : ${newCount} votes en ${IP_WINDOW_MIN} min`, ip, email);
    }
    return { flagged };
  }

  await supabase.from("ip_sessions").insert({
    ip_address: ip, voter_email: email || null, vote_count: 1, flagged: false
  });
  return { flagged: false };
}

function adminAuth(req, res, next) {
  const key = req.headers["x-admin-secret"] || req.query.admin_secret;
  if (!key || key !== ADMIN_SECRET) return fail(res, "Accès non autorisé.", 401);
  next();
}

//  SingPay — couche d'abstraction
async function initSingPayPayment({
  amount,
  reference,
  clientMsisdn,
  portefeuille,
  disbursement,
  isTransfer = false,
  mavianceServiceNumber = null,
  network = null  // "airtel" | "moov" | null (auto-détecté si null)
}) {
  if (!amount || amount <= 0)  throw new Error("Montant invalide.");
  if (!reference)              throw new Error("Référence manquante.");
  if (!clientMsisdn)           throw new Error("Numéro client requis.");
  if (!portefeuille)           throw new Error("Wallet ID SingPay (SINGPAY_PORTEFEUILLE) non configuré.");

  let endpoint;
  let body;

  if (mavianceServiceNumber) {
    // Paiement Maviance
    endpoint = `${SINGPAY_BASE_URL}/maviance/paiement`;
    body = {
      amount,
      reference,
      client_msisdn:        String(clientMsisdn).replace(/\s/g, ""),
      portefeuille,
      mavianceServiceNumber,
      isTransfer
    };
    if (disbursement) body.disbursement = disbursement;
  } else {
    // Détection Airtel / Moov
    const resolvedNetwork = network || detectNetwork(clientMsisdn);

    if (resolvedNetwork === "airtel") {
      endpoint = `${SINGPAY_BASE_URL}/74/paiement`;
    } else if (resolvedNetwork === "moov") {
      endpoint = `${SINGPAY_BASE_URL}/62/paiement`;
    } else {
      throw new Error(
        "Réseau mobile non reconnu. Précisez 'airtel' ou 'moov' dans le champ network."
      );
    }

    body = {
      amount,
      reference,
      client_msisdn: String(clientMsisdn).replace(/\s/g, ""),
      portefeuille,
      isTransfer
    };
    if (disbursement) body.disbursement = disbursement;
  }

  const response = await axios.post(endpoint, body, {
    headers: { "Content-Type": "application/json" },
    timeout: 25000
  });

  const data = response.data;

  // SingPay retourne { transaction, status }
  if (!data || !data.transaction) {
    throw new Error(
      `SingPay a refusé la demande : ${data?.status?.message || JSON.stringify(data)}`
    );
  }

  return {
    singpayTransactionId: data.transaction.id || data.transaction._id,
    reference:            data.transaction.reference,
    status:               data.transaction.status || "Start",
    rawResponse:          data
  };
}

/**
 * Vérifie le statut d'une transaction SingPay via son ID.
 */
async function verifySingPayTransaction(singpayTransactionId) {
  const response = await axios.get(
    `${SINGPAY_BASE_URL}/transaction/api/status/${singpayTransactionId}`,
    { timeout: 15000 }
  );

  const data = response.data;
  if (!data || !data.transaction) {
    throw new Error(`Vérification SingPay échouée : ${JSON.stringify(data)}`);
  }

  const tx     = data.transaction;
  const status = tx.status;   // Start | Partenaire | Terminate | Disbursement | Refund
  const result = tx.result;   // Success | PasswordError | BalanceError | TimeOutError | Error

  let normalizedStatus;
  if (status === "Terminate") {
    normalizedStatus = result === "Success" ? "completed" : "failed";
  } else if (status === "Start" || status === "Partenaire") {
    normalizedStatus = "pending";
  } else if (status === "Refund") {
    normalizedStatus = "refunded";
  } else {
    normalizedStatus = "pending";
  }

  return {
    status:               normalizedStatus,
    rawStatus:            status,
    rawResult:            result,
    singpayTransactionId: tx.id || tx._id,
    reference:            tx.reference,
    montant:              tx.amount,
    clientMsisdn:         tx.client_msisdn,
    airtelMoneyId:        tx.airtel_money_id || null,
    updatedAt:            tx.updated_at
  };
}

/**
 * Vérifie une transaction par référence marchand.
 */
async function verifySingPayByReference(reference) {
  const response = await axios.get(
    `${SINGPAY_BASE_URL}/transaction/api/search/by-reference/${reference}`,
    { timeout: 15000 }
  );

  const tx = response.data;
  if (!tx) throw new Error("Transaction introuvable par référence.");

  const status = tx.status;
  const result = tx.result;

  const normalizedStatus =
    (status === "Terminate" && result === "Success") ? "completed" :
    (status === "Terminate")                         ? "failed"    :
    (status === "Refund")                            ? "refunded"  : "pending";

  return {
    status:               normalizedStatus,
    rawStatus:            status,
    rawResult:            result,
    singpayTransactionId: tx.id || tx._id,
    reference:            tx.reference,
    montant:              tx.amount,
    clientMsisdn:         tx.client_msisdn
  };
}

/**
 * Récupère le lien de paiement externe SingPay (pour navigateur web).
 */
async function getSingPayExternalLink({
  portefeuille,
  reference,
  redirectSuccess,
  redirectError,
  amount,
  disbursement,
  logoURL,
  isTransfer = false
}) {
  const body = {
    portefeuille, reference, amount,
    redirect_success: redirectSuccess,
    redirect_error:   redirectError,
    isTransfer
  };
  if (disbursement) body.disbursement = disbursement;
  if (logoURL)      body.logoURL      = logoURL;

  const response = await axios.post(`${SINGPAY_BASE_URL}/ext`, body, {
    headers: { "Content-Type": "application/json" },
    timeout: 20000
  });

  const data = response.data;
  if (!data || !data.link) {
    throw new Error(`SingPay /ext : ${data?.status?.message || JSON.stringify(data)}`);
  }
  return { link: data.link, exp: data.exp };
}

async function singPayTransfer({ reference, disbursement, amount }) {
  const response = await axios.post(
    `${SINGPAY_BASE_URL}/transfer`,
    { reference, disbursement, amount },
    { headers: { "Content-Type": "application/json" }, timeout: 20000 }
  );

  const data = response.data;
  if (!data) throw new Error("Réponse vide de SingPay Transfer.");
  return data;
}

/**
 * Liste les transferts d'une transaction SingPay.
 */
async function listSingPayTransfers(reference) {
  const response = await axios.get(
    `${SINGPAY_BASE_URL}/transfer/transaction/${reference}`,
    { timeout: 15000 }
  );
  return response.data;
}

//  creditVotes — crédit des votes après paiement confirmé
async function creditVotes(paymentId) {
  const { data: payment, error: payErr } = await supabase
    .from("payments").select("*").eq("id", paymentId).single();

  if (payErr || !payment) return { error: "Paiement introuvable." };
  if (payment.statut === "completed") return { alreadyProcessed: true };
  if (payment.statut === "failed")    return { error: "Paiement échoué — impossible de créditer." };

  const { data: candidate } = await supabase
    .from("candidates").select("id, statut, contest_id").eq("id", payment.candidate_id).single();
  if (!candidate || candidate.statut !== "validated") {
    return { error: "Candidat non valide au moment du crédit." };
  }

  const { data: contest } = await supabase
    .from("contests").select("id, statut, date_fin").eq("id", payment.contest_id).single();
  if (!contest || contest.statut !== "active" || new Date(contest.date_fin) < new Date()) {
    return { error: "Concours non actif ou terminé au moment du crédit." };
  }

  const { error: voteErr } = await supabase.from("votes").insert({
    candidate_id: payment.candidate_id,
    contest_id:   payment.contest_id,
    payment_id:   paymentId,
    voter_email:  payment.voter_email,
    voter_phone:  payment.voter_phone,
    quantite:     payment.quantite_votes,
    ip_address:   payment.ip_address
  });

  if (voteErr) {
    if (voteErr.code === "23505") return { alreadyProcessed: true };
    return { error: voteErr.message };
  }

  await supabase.rpc("increment_votes", {
    cid:    payment.candidate_id,
    amount: payment.quantite_votes
  });

  await supabase.from("payments").update({
    statut: "completed", updated_at: new Date().toISOString()
  }).eq("id", paymentId);

  return { success: true };
}

 //Calcule et envoie les récompenses aux 3 premiers gagnants d'un concours
async function distributeRewards(contestId, { sourceReference, dryRun = false } = {}) {
  // 1. Récupération du concours
  const { data: contest, error: cErr } = await supabase
    .from("contests").select("*").eq("id", contestId).single();
  if (cErr || !contest) throw new Error("Concours introuvable.");
  if (contest.statut !== "finished") throw new Error("Le concours doit être terminé pour distribuer les récompenses.");

  // 2. Revenus totaux du concours
  const { data: completedPayments } = await supabase
    .from("payments").select("montant")
    .eq("contest_id", contestId).eq("statut", "completed");

  const totalRevenue = (completedPayments || []).reduce((s, p) => s + p.montant, 0);
  if (totalRevenue <= 0) throw new Error("Aucun revenu à distribuer.");

  // 3. Classement des 3 premiers
  const { data: topCandidates } = await supabase
    .from("candidates")
    .select("id, nom, pseudo, phone, wallet_disbursement, total_votes")
    .eq("contest_id", contestId).eq("statut", "validated")
    .order("total_votes", { ascending: false }).limit(3);

  if (!topCandidates || topCandidates.length === 0) throw new Error("Aucun candidat classé.");

  // 4. Calcul des montants
  const percentages = [
    parseFloat(contest.reward_1st || 50),
    parseFloat(contest.reward_2nd || 30),
    parseFloat(contest.reward_3rd || 20)
  ];

  const rewards = topCandidates.map((candidate, i) => ({
    rank:         i + 1,
    candidate_id: candidate.id,
    nom:          candidate.nom,
    pseudo:       candidate.pseudo,
    phone:        candidate.phone,
    wallet_disbursement: candidate.wallet_disbursement,
    percentage:   percentages[i] || 0,
    amount:       Math.floor((totalRevenue * (percentages[i] || 0)) / 100),
    total_votes:  candidate.total_votes
  }));

  if (dryRun) {
    return { dryRun: true, totalRevenue, rewards, contestId };
  }

  // 5. Envoi des transferts SingPay
  const results = [];
  const refBase  = sourceReference || contestId;

  for (const reward of rewards) {
    if (!reward.wallet_disbursement) {
      results.push({
        ...reward, status: "skipped",
        reason: "wallet_disbursement non renseigné pour ce candidat."
      });
      continue;
    }
    if (reward.amount <= 0) {
      results.push({ ...reward, status: "skipped", reason: "Montant nul." });
      continue;
    }

    try {
      const transfer = await singPayTransfer({
        reference:    refBase,
        disbursement: reward.wallet_disbursement,
        amount:       reward.amount
      });

      // Enregistrement en base
      await supabase.from("reward_transfers").insert({
        contest_id:          contestId,
        candidate_id:        reward.candidate_id,
        rank:                reward.rank,
        amount:              reward.amount,
        percentage:          reward.percentage,
        wallet_disbursement: reward.wallet_disbursement,
        singpay_reference:   transfer.reference || refBase,
        is_finish:           transfer.isFinish  || false,
        statut:              "sent",
        raw_response:        transfer
      });

      results.push({ ...reward, status: "sent", transfer });
    } catch (err) {
      // Enregistre l'échec mais continue les autres transferts
      await supabase.from("reward_transfers").insert({
        contest_id:          contestId,
        candidate_id:        reward.candidate_id,
        rank:                reward.rank,
        amount:              reward.amount,
        percentage:          reward.percentage,
        wallet_disbursement: reward.wallet_disbursement,
        statut:              "failed",
        error_message:       err.message
      });
      results.push({ ...reward, status: "failed", error: err.message });
    }
  }

  return { totalRevenue, rewards: results, contestId };
}

//  Routes publiques
app.get("/api/health", async (_req, res) => {
  const { error: dbErr } = await supabase.from("contests").select("id").limit(1);
  return ok(res, {
    app:         "LlamaBuzz",
    version:     "2.0.0",
    timestamp:   new Date().toISOString(),
    environment: NODE_ENV,
    database:    dbErr ? "unreachable" : "ok",
    payment:     "SingPay (Airtel Money + Moov Money)"
  });
});

// Concours
app.get("/api/contests", async (req, res) => {
  try {
    const { statut } = req.query;
    let query = supabase.from("contests").select("*").order("created_at", { ascending: false });
    if (statut) query = query.eq("statut", statut);
    const { data, error } = await query;
    if (error) return fail(res, error.message, 500);
    return ok(res, { contests: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

app.get("/api/contests/active", async (_req, res) => {
  try {
    const { data: contest, error } = await supabase
      .from("contests").select("*").eq("statut", "active")
      .order("created_at", { ascending: false }).limit(1).maybeSingle();

    if (error) return fail(res, error.message, 500);
    if (!contest) return fail(res, "Aucun concours actif.", 404);

    const [{ count: totalCandidates }, voteAgg] = await Promise.all([
      supabase.from("candidates").select("*", { count: "exact", head: true })
        .eq("contest_id", contest.id).eq("statut", "validated"),
      supabase.from("votes").select("quantite").eq("contest_id", contest.id)
    ]);

    const totalVotes   = (voteAgg.data || []).reduce((s, v) => s + v.quantite, 0);
    const totalRevenue = totalVotes * (contest.prix_vote || VOTE_PRICE_FCFA);

    return ok(res, {
      contest,
      stats: {
        totalCandidates, totalVotes, totalRevenue,
        rewards: {
          first:  (totalRevenue * (contest.reward_1st || 50)) / 100,
          second: (totalRevenue * (contest.reward_2nd || 30)) / 100,
          third:  (totalRevenue * (contest.reward_3rd || 20)) / 100
        }
      }
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

app.get("/api/contests/:id", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("contests").select("*").eq("id", req.params.id).single();
    if (error) return fail(res, "Concours introuvable.", 404);
    return ok(res, { contest: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Candidats
app.get("/api/candidates", async (req, res) => {
  try {
    const { contest_id, search, limit, page } = req.query;
    const { offset, limit: lim, page: pg } = paginate(page, limit);

    let query = supabase
      .from("candidates")
      .select("id, nom, pseudo, slug, photo_url, bio, reseaux, statut, total_votes, created_at", { count: "exact" })
      .eq("statut", "validated")
      .order("total_votes", { ascending: false })
      .range(offset, offset + lim - 1);

    if (contest_id) query = query.eq("contest_id", contest_id);
    if (search)     query = query.or(`nom.ilike.%${search}%,pseudo.ilike.%${search}%`);

    const { data, error, count } = await query;
    if (error) return fail(res, error.message, 500);

    const ranked = (data || []).map((c, i) => ({ ...c, position: offset + i + 1 }));
    return ok(res, { candidates: ranked, total: count, page: pg, limit: lim });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

app.get("/api/candidates/slug/:slug", async (req, res) => {
  try {
    const { data: candidate, error } = await supabase
      .from("candidates").select("*").eq("slug", req.params.slug).eq("statut", "validated").single();

    if (error || !candidate) return fail(res, "Candidat introuvable.", 404);

    const { count: rankCount } = await supabase
      .from("candidates").select("*", { count: "exact", head: true })
      .eq("contest_id", candidate.contest_id).eq("statut", "validated")
      .gt("total_votes", candidate.total_votes);

    return ok(res, { candidate: { ...candidate, position: (rankCount || 0) + 1 } });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

app.get("/api/candidates/:id", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("candidates").select("*").eq("id", req.params.id).eq("statut", "validated").single();
    if (error || !data) return fail(res, "Candidat introuvable.", 404);
    return ok(res, { candidate: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Classement
app.get("/api/leaderboard", async (req, res) => {
  try {
    const { contest_id, top = "10" } = req.query;

    let query = supabase
      .from("candidates")
      .select("id, nom, pseudo, slug, photo_url, total_votes, reseaux")
      .eq("statut", "validated")
      .order("total_votes", { ascending: false });

    if (contest_id) query = query.eq("contest_id", contest_id);
    if (top !== "all") query = query.limit(Math.min(parseInt(top), 200));

    const { data, error } = await query;
    if (error) return fail(res, error.message, 500);

    const ranked      = (data || []).map((c, i) => ({ ...c, position: i + 1 }));
    const totalVotes  = ranked.reduce((s, c) => s + (c.total_votes || 0), 0);

    return ok(res, {
      leaderboard: ranked.map(c => ({
        ...c,
        percentage: totalVotes > 0 ? ((c.total_votes / totalVotes) * 100).toFixed(2) : "0.00"
      })),
      totalVotes
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

app.get("/api/leaderboard/history", async (req, res) => {
  try {
    const { contest_id } = req.query;
    if (!contest_id) return fail(res, "contest_id requis.");

    const { data, error } = await supabase
      .from("votes")
      .select("candidate_id, quantite, created_at, candidates(nom, pseudo, photo_url)")
      .eq("contest_id", contest_id).order("created_at", { ascending: true });

    if (error) return fail(res, error.message, 500);

    const byDay = {};
    (data || []).forEach(v => {
      const day = v.created_at.slice(0, 10);
      if (!byDay[day]) byDay[day] = {};
      const cid = v.candidate_id;
      if (!byDay[day][cid]) {
        byDay[day][cid] = {
          candidate_id: cid,
          nom:       v.candidates?.nom,
          pseudo:    v.candidates?.pseudo,
          photo_url: v.candidates?.photo_url,
          votes:     0
        };
      }
      byDay[day][cid].votes += v.quantite;
    });

    const history = Object.entries(byDay).map(([date, candidates]) => ({
      date,
      ranking: Object.values(candidates)
        .sort((a, b) => b.votes - a.votes)
        .map((c, i) => ({ ...c, position: i + 1 }))
    }));

    return ok(res, { history });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Inscription candidat
app.post("/api/candidates/register", candidateLimiter, async (req, res) => {
  try {
    const { nom, pseudo, contest_id, phone, email, photo_url, bio, reseaux } = req.body;

    if (!nom)        return fail(res, "nom est requis.");
    if (!contest_id) return fail(res, "contest_id est requis.");
    if (!phone)      return fail(res, "phone est requis.");
    if (email && !isValidEmail(email)) return fail(res, "Email invalide.");
    if (!isValidPhone(phone))          return fail(res, "Numéro de téléphone invalide.");

    const { data: contest } = await supabase
      .from("contests").select("id, statut, date_debut").eq("id", contest_id).maybeSingle();
    if (!contest) return fail(res, "Concours introuvable.", 404);
    if (!["draft", "active"].includes(contest.statut)) {
      return fail(res, "Ce concours n'accepte plus de nouvelles inscriptions.");
    }

    if (pseudo) {
      const { count } = await supabase.from("candidates")
        .select("*", { count: "exact", head: true }).eq("contest_id", contest_id).eq("pseudo", pseudo);
      if (count > 0) return fail(res, "Ce pseudo est déjà pris dans ce concours.");
    }

    const { count: phoneExists } = await supabase.from("candidates")
      .select("*", { count: "exact", head: true }).eq("contest_id", contest_id).eq("phone", phone);
    if (phoneExists > 0) return fail(res, "Un candidat avec ce numéro est déjà inscrit dans ce concours.");

    let slug = slugify(pseudo || nom);
    const { count: existingSlug } = await supabase.from("candidates")
      .select("*", { count: "exact", head: true }).like("slug", `${slug}%`);
    if (existingSlug > 0) slug = `${slug}-${Date.now()}`;

    const { data, error } = await supabase.from("candidates").insert({
      nom, pseudo, contest_id, slug, phone, email: email || null,
      photo_url: photo_url || null, bio: bio || null, reseaux: reseaux || {},
      statut: "pending", ip_address: getClientIP(req)
    }).select().single();

    if (error) return fail(res, error.message, 500);
    return ok(res, {
      message: "Inscription reçue. Votre candidature est en attente de validation.",
      candidate: { id: data.id, nom: data.nom, pseudo: data.pseudo, slug: data.slug, statut: data.statut }
    }, 201);
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

//  Paiement — initiation vote via SingPay
app.post("/api/votes/initiate", voteLimiter, async (req, res) => {
  try {
    const {
      candidate_id,
      quantite      = 1,
      voter_name,
      voter_phone,
      voter_email   = "",
      network       = null,
      maviance_service_number = null
    } = req.body;

    const ip        = getClientIP(req);
    const userAgent = req.headers["user-agent"] || "unknown";

    // Validation
    if (!candidate_id) return fail(res, "candidate_id requis.");
    if (!voter_name)   return fail(res, "voter_name requis.");
    if (!voter_phone)  return fail(res, "voter_phone requis (numéro Mobile Money du votant).");
    if (!isValidPhone(voter_phone)) return fail(res, "Numéro de téléphone invalide.");
    if (voter_email && !isValidEmail(voter_email)) return fail(res, "Email invalide.");

    const qty = parseInt(quantite);
    if (isNaN(qty) || qty < 1 || qty > 10000) return fail(res, "Quantité invalide (1–10000).");

    // ── Anti-fraude IP ───────────────────────────
    const { flagged } = await checkAndUpdateIPSession(ip, voter_email);
    if (flagged) {
      await logFraud("VOTE_IP_FLAGGED", `Tentative de vote depuis IP suspecte : ${ip}`, ip, voter_email, req.body);
      return fail(res, "Activité suspecte détectée. Contactez le support.", 429);
    }

    // Candidat
    const { data: candidate, error: cErr } = await supabase
      .from("candidates").select("id, nom, contest_id, statut").eq("id", candidate_id).single();
    if (cErr || !candidate) return fail(res, "Candidat introuvable.", 404);
    if (candidate.statut !== "validated") return fail(res, "Ce candidat n'est pas éligible au vote.");

    // Concours
    const { data: contest } = await supabase
      .from("contests").select("id, statut, date_debut, date_fin, prix_vote, titre")
      .eq("id", candidate.contest_id).single();
    if (!contest || contest.statut !== "active") return fail(res, "Aucun concours actif pour ce candidat.");

    const now = new Date();
    if (now < new Date(contest.date_debut)) return fail(res, "Le concours n'a pas encore commencé.");
    if (now > new Date(contest.date_fin))   return fail(res, "Le concours est terminé.");

    const prixUnitaire = contest.prix_vote || VOTE_PRICE_FCFA;
    const montantTotal = qty * prixUnitaire;

    // Détection réseau automatique
    const resolvedNetwork = network || (maviance_service_number ? "maviance" : detectNetwork(voter_phone));
    const provider        = maviance_service_number ? "maviance"
                          : resolvedNetwork === "airtel" ? "airtel_money"
                          : resolvedNetwork === "moov"   ? "moov_money"
                          : null;

    if (!provider) {
      return fail(res, "Réseau mobile non reconnu. Ajoutez le champ 'network' (airtel ou moov).");
    }

    // Référence marchande unique
    const reference = `VOTE-${uuidv4().replace(/-/g, "").slice(0, 20).toUpperCase()}`;

    // Création du paiement en base (pending)
    const { data: payment, error: pErr } = await supabase.from("payments").insert({
      candidate_id,
      contest_id:    contest.id,
      voter_email:   voter_email || null,
      voter_name,
      voter_phone,
      montant:       montantTotal,
      quantite_votes: qty,
      statut:        "pending",
      provider,
      singpay_reference: reference,
      ip_address:    ip,
      user_agent:    userAgent
    }).select().single();

    if (pErr) return fail(res, pErr.message, 500);

    // ── Appel SingPay
    
    let singpayResult;
    try {
      singpayResult = await initSingPayPayment({
        amount:               montantTotal,
        reference,
        clientMsisdn:         voter_phone,
        portefeuille:         SINGPAY_PORTEFEUILLE,
        disbursement:         SINGPAY_DISBURSEMENT,
        isTransfer:           false,
        mavianceServiceNumber: maviance_service_number,
        network:              resolvedNetwork === "maviance" ? null : resolvedNetwork
      });
    } catch (spErr) {
      await supabase.from("payments").update({
        statut: "failed", updated_at: new Date().toISOString()
      }).eq("id", payment.id);
      return fail(res, `Erreur SingPay : ${spErr.message}`, 502);
    }

    // Sauvegarde de l'ID transaction SingPay
    await supabase.from("payments").update({
      singpay_transaction_id: singpayResult.singpayTransactionId,
      singpay_raw_status:     singpayResult.status
    }).eq("id", payment.id);

    return ok(res, {
      payment_id:             payment.id,
      singpay_transaction_id: singpayResult.singpayTransactionId,
      singpay_reference:      reference,
      provider,
      network:                resolvedNetwork,
      montant:                montantTotal,
      quantite:               qty,
      statut:                 "pending",
      message:                "✅ USSD Push envoyé. Validez le paiement sur votre téléphone."
    }, 201);
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Paiement externe
app.post("/api/votes/initiate-web", voteLimiter, async (req, res) => {
  try {
    const {
      candidate_id,
      quantite    = 1,
      voter_name,
      voter_phone,
      voter_email = "",
      logo_url    = null
    } = req.body;

    const ip        = getClientIP(req);
    const userAgent = req.headers["user-agent"] || "unknown";

    if (!candidate_id) return fail(res, "candidate_id requis.");
    if (!voter_name)   return fail(res, "voter_name requis.");
    if (!voter_phone)  return fail(res, "voter_phone requis.");
    if (!isValidPhone(voter_phone)) return fail(res, "Numéro de téléphone invalide.");
    if (voter_email && !isValidEmail(voter_email)) return fail(res, "Email invalide.");

    const qty = parseInt(quantite);
    if (isNaN(qty) || qty < 1 || qty > 10000) return fail(res, "Quantité invalide (1–10000).");

    const { flagged } = await checkAndUpdateIPSession(ip, voter_email);
    if (flagged) {
      return fail(res, "Activité suspecte détectée. Contactez le support.", 429);
    }

    const { data: candidate } = await supabase
      .from("candidates").select("id, nom, contest_id, statut").eq("id", candidate_id).single();
    if (!candidate || candidate.statut !== "validated") return fail(res, "Candidat non éligible.", 404);

    const { data: contest } = await supabase
      .from("contests").select("id, statut, date_debut, date_fin, prix_vote, titre")
      .eq("id", candidate.contest_id).single();
    if (!contest || contest.statut !== "active") return fail(res, "Concours non actif.");

    const now = new Date();
    if (now < new Date(contest.date_debut)) return fail(res, "Le concours n'a pas encore commencé.");
    if (now > new Date(contest.date_fin))   return fail(res, "Le concours est terminé.");

    const montantTotal = qty * (contest.prix_vote || VOTE_PRICE_FCFA);
    const reference    = `VOTE-${uuidv4().replace(/-/g, "").slice(0, 20).toUpperCase()}`;

    const { data: payment, error: pErr } = await supabase.from("payments").insert({
      candidate_id,
      contest_id:    contest.id,
      voter_email:   voter_email || null,
      voter_name,
      voter_phone,
      montant:       montantTotal,
      quantite_votes: qty,
      statut:        "pending",
      provider:      "singpay_web",
      singpay_reference: reference,
      ip_address:    ip,
      user_agent:    userAgent
    }).select().single();

    if (pErr) return fail(res, pErr.message, 500);

    let extLink;
    try {
      extLink = await getSingPayExternalLink({
        portefeuille:    SINGPAY_PORTEFEUILLE,
        reference,
        redirectSuccess: `${BASE_URL}/api/payments/return/${payment.id}?status=success`,
        redirectError:   `${BASE_URL}/api/payments/return/${payment.id}?status=error`,
        amount:          montantTotal,
        disbursement:    SINGPAY_DISBURSEMENT,
        logoURL:         logo_url,
        isTransfer:      false
      });
    } catch (spErr) {
      await supabase.from("payments").update({ statut: "failed", updated_at: new Date().toISOString() })
        .eq("id", payment.id);
      return fail(res, `Erreur SingPay /ext : ${spErr.message}`, 502);
    }

    await supabase.from("payments").update({
      singpay_raw_status: "Start",
      singpay_link_exp:   extLink.exp
    }).eq("id", payment.id);

    return ok(res, {
      payment_id:        payment.id,
      singpay_reference: reference,
      payment_url:       extLink.link,
      link_expiry:       extLink.exp,
      montant:           montantTotal,
      quantite:          qty
    }, 201);
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Webhook SingPay
app.post("/api/payments/webhook/singpay", async (req, res) => {
  try {
    const body = req.body;

    // SingPay envoie la transaction mise à jour
    const tx = body.transaction || body;
    if (!tx || !tx.reference) {
      return res.status(200).json({ received: true, ignored: true, reason: "no_transaction" });
    }

    const reference = tx.reference;
    const status    = tx.status;
    const result    = tx.result;

    // Retrouver le paiement via la référence marchande
    const { data: payment } = await supabase
      .from("payments").select("*").eq("singpay_reference", reference).maybeSingle();

    if (!payment) {
      return res.status(200).json({ received: true, ignored: true, reason: "payment_not_found" });
    }

    if (payment.statut === "completed") {
      return res.status(200).json({ received: true, ignored: true, reason: "already_completed" });
    }

    // Mise à jour du statut SingPay brut
    await supabase.from("payments").update({
      singpay_transaction_id: tx.id || tx._id || payment.singpay_transaction_id,
      singpay_raw_status:     status,
      singpay_raw_result:     result,
      updated_at:             new Date().toISOString()
    }).eq("id", payment.id);

    if (status === "Terminate" && result === "Success") {
      await supabase.from("payments").update({
        montant_confirme:  tx.amount  || payment.montant,
        airtel_money_id:   tx.airtel_money_id || null,
        moyen_paiement:    payment.provider
      }).eq("id", payment.id);

      const creditResult = await creditVotes(payment.id);
      if (creditResult.error && !creditResult.alreadyProcessed) {
        console.error(`❌ creditVotes(${payment.id}) :`, creditResult.error);
      }

    } else if (status === "Terminate" && result !== "Success") {
      await supabase.from("payments").update({
        statut:     "failed",
        updated_at: new Date().toISOString()
      }).eq("id", payment.id);
    }

    return res.status(200).json({ received: true, reference, status, result });
  } catch (err) {
    console.error("🔴 Erreur webhook SingPay :", err.message);
    return res.status(200).json({ received: true, error: err.message });
  }
});

// Retour paiement
app.get("/api/payments/return/:paymentId", async (req, res) => {
  try {
    const { paymentId } = req.params;
    const qStatus       = req.query.status;

    const { data: payment } = await supabase
      .from("payments").select("*, candidates(nom, slug, photo_url)")
      .eq("id", paymentId).single();
    if (!payment) return fail(res, "Paiement introuvable.", 404);

    // Re-vérification si paiement encore en attente
    if (payment.statut === "pending" && payment.singpay_transaction_id) {
      try {
        const verification = await verifySingPayTransaction(payment.singpay_transaction_id);

        await supabase.from("payments").update({
          singpay_raw_status: verification.rawStatus,
          singpay_raw_result: verification.rawResult,
          airtel_money_id:    verification.airtelMoneyId || null,
          montant_confirme:   verification.montant || payment.montant
        }).eq("id", paymentId);

        if (verification.status === "completed") {
          await creditVotes(paymentId);
        } else if (verification.status === "failed") {
          await supabase.from("payments").update({
            statut: "failed", updated_at: new Date().toISOString()
          }).eq("id", paymentId);
        }
      } catch (verifyErr) {
        console.warn("⚠️  Vérification retour paiement :", verifyErr.message);
      }
    }

    // Re-lecture après mise à jour
    const { data: updated } = await supabase
      .from("payments")
      .select("statut, quantite_votes, montant, voter_email, voter_name, moyen_paiement, singpay_raw_result")
      .eq("id", paymentId).single();

    const isCompleted = updated?.statut === "completed";

    return ok(res, {
      payment_id:     paymentId,
      statut:         updated?.statut,
      votes:          updated?.quantite_votes,
      montant:        updated?.montant,
      moyen_paiement: updated?.moyen_paiement || null,
      candidate:      payment.candidates || null,
      message: isCompleted
        ? `✅ Merci ${updated?.voter_name} ! Vos ${updated?.quantite_votes} vote(s) ont bien été enregistrés.`
        : updated?.statut === "failed"
          ? `❌ Le paiement a échoué (${updated?.singpay_raw_result || "raison inconnue"}).`
          : "⏳ Paiement en cours de vérification, patientez quelques instants."
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Statut d'un paiement
app.get("/api/payments/status/:paymentId", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("payments")
      .select("id, statut, quantite_votes, montant, moyen_paiement, provider, created_at, updated_at, singpay_raw_status, singpay_raw_result")
      .eq("id", req.params.paymentId).single();

    if (error || !data) return fail(res, "Paiement introuvable.", 404);
    return ok(res, { payment: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Vérification manuelle d'un paiement
app.post("/api/payments/verify", async (req, res) => {
  try {
    const { payment_id, singpay_reference, singpay_transaction_id } = req.body;
    if (!payment_id && !singpay_reference && !singpay_transaction_id) {
      return fail(res, "payment_id, singpay_reference ou singpay_transaction_id requis.");
    }

    let payment;
    if (payment_id) {
      const { data } = await supabase.from("payments").select("*").eq("id", payment_id).single();
      payment = data;
    } else if (singpay_reference) {
      const { data } = await supabase.from("payments").select("*").eq("singpay_reference", singpay_reference).single();
      payment = data;
    } else {
      const { data } = await supabase.from("payments").select("*").eq("singpay_transaction_id", singpay_transaction_id).single();
      payment = data;
    }

    if (!payment) return fail(res, "Paiement introuvable.", 404);
    if (payment.statut === "completed") {
      return ok(res, { payment_id: payment.id, statut: "completed", alreadyProcessed: true });
    }

    // Vérification via SingPay
    let verification;
    if (payment.singpay_transaction_id) {
      verification = await verifySingPayTransaction(payment.singpay_transaction_id);
    } else if (payment.singpay_reference) {
      verification = await verifySingPayByReference(payment.singpay_reference);
    } else {
      return fail(res, "Aucun identifiant SingPay associé à ce paiement.");
    }

    await supabase.from("payments").update({
      singpay_raw_status: verification.rawStatus,
      singpay_raw_result: verification.rawResult,
      airtel_money_id:    verification.airtelMoneyId || null,
      montant_confirme:   verification.montant || payment.montant
    }).eq("id", payment.id);

    if (verification.status === "completed") {
      const result = await creditVotes(payment.id);
      return ok(res, { payment_id: payment.id, statut: "completed", result, verification });
    }

    if (verification.status === "failed") {
      await supabase.from("payments").update({
        statut: "failed", updated_at: new Date().toISOString()
      }).eq("id", payment.id);
    }

    return ok(res, {
      payment_id:  payment.id,
      statut:      verification.status,
      rawStatus:   verification.rawStatus,
      rawResult:   verification.rawResult
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Historique votes d'un votant
app.get("/api/votes/history", async (req, res) => {
  try {
    const { voter_email, voter_phone, contest_id } = req.query;
    if (!voter_email && !voter_phone) return fail(res, "voter_email ou voter_phone requis.");

    let query = supabase
      .from("payments")
      .select("id, candidate_id, contest_id, montant, quantite_votes, statut, moyen_paiement, provider, created_at, candidates(nom, pseudo, photo_url, slug)")
      .eq("statut", "completed").order("created_at", { ascending: false }).limit(100);

    if (voter_email) query = query.eq("voter_email", voter_email);
    if (voter_phone) query = query.eq("voter_phone", voter_phone);
    if (contest_id)  query = query.eq("contest_id",  contest_id);

    const { data, error } = await query;
    if (error) return fail(res, error.message, 500);

    const totalVotes = (data || []).reduce((s, p) => s + p.quantite_votes, 0);
    const totalSpent = (data || []).reduce((s, p) => s + p.montant, 0);

    return ok(res, { history: data, totalVotes, totalSpent });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Récompenses publiques d'un concours
app.get("/api/contests/:id/rewards", async (req, res) => {
  try {
    const { data: contest } = await supabase
      .from("contests").select("*").eq("id", req.params.id).single();
    if (!contest) return fail(res, "Concours introuvable.", 404);

    // Revenus totaux
    const { data: completedPayments } = await supabase
      .from("payments").select("montant")
      .eq("contest_id", req.params.id).eq("statut", "completed");

    const totalRevenue = (completedPayments || []).reduce((s, p) => s + p.montant, 0);

    // Top 3
    const { data: topCandidates } = await supabase
      .from("candidates")
      .select("id, nom, pseudo, photo_url, slug, total_votes")
      .eq("contest_id", req.params.id).eq("statut", "validated")
      .order("total_votes", { ascending: false }).limit(3);

    const percentages = [contest.reward_1st || 50, contest.reward_2nd || 30, contest.reward_3rd || 20];

    const rewards = (topCandidates || []).map((c, i) => ({
      rank:        i + 1,
      candidate:   c,
      percentage:  percentages[i] || 0,
      amount:      Math.floor((totalRevenue * (percentages[i] || 0)) / 100)
    }));

    // Transferts déjà effectués
    const { data: transfers } = await supabase
      .from("reward_transfers").select("rank, amount, statut, created_at")
      .eq("contest_id", req.params.id).order("rank", { ascending: true });

    return ok(res, { totalRevenue, rewards, transfers: transfers || [] });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

//  Routes ADMIN
const adminRouter = express.Router();
adminRouter.use(adminAuth);
adminRouter.use(adminLimiter);

// Dashboard
adminRouter.get("/dashboard", async (_req, res) => {
  try {
    const [
      { data: contests },
      { count: totalCandidates },
      { count: validatedCandidates },
      { count: pendingCandidates },
      { data: paymentsCompleted },
      { count: totalPayments },
      { count: pendingPayments },
      { count: fraudAlerts },
      { count: flaggedIPs }
    ] = await Promise.all([
      supabase.from("contests").select("*").order("created_at", { ascending: false }),
      supabase.from("candidates").select("*", { count: "exact", head: true }),
      supabase.from("candidates").select("*", { count: "exact", head: true }).eq("statut", "validated"),
      supabase.from("candidates").select("*", { count: "exact", head: true }).eq("statut", "pending"),
      supabase.from("payments").select("montant, quantite_votes, provider").eq("statut", "completed"),
      supabase.from("payments").select("*", { count: "exact", head: true }),
      supabase.from("payments").select("*", { count: "exact", head: true }).eq("statut", "pending"),
      supabase.from("fraud_logs").select("*", { count: "exact", head: true }),
      supabase.from("ip_sessions").select("*", { count: "exact", head: true }).eq("flagged", true)
    ]);

    const totalRevenue  = (paymentsCompleted || []).reduce((s, p) => s + p.montant, 0);
    const totalVotes    = (paymentsCompleted || []).reduce((s, p) => s + p.quantite_votes, 0);
    const activeContest = (contests || []).find(c => c.statut === "active") || null;

    // Répartition par provider
    const byProvider = {};
    (paymentsCompleted || []).forEach(p => {
      const prov = p.provider || "inconnu";
      if (!byProvider[prov]) byProvider[prov] = { count: 0, revenue: 0 };
      byProvider[prov].count++;
      byProvider[prov].revenue += p.montant;
    });

    return ok(res, {
      overview: {
        totalCandidates, validatedCandidates, pendingCandidates,
        totalVotes, totalRevenue, totalPayments, pendingPayments,
        fraudAlerts, flaggedIPs, byProvider, activeContest,
        rewards: activeContest ? {
          first:  Math.floor((totalRevenue * (activeContest.reward_1st || 50)) / 100),
          second: Math.floor((totalRevenue * (activeContest.reward_2nd || 30)) / 100),
          third:  Math.floor((totalRevenue * (activeContest.reward_3rd || 20)) / 100)
        } : null
      }
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Concours CRUD
adminRouter.get("/contests", async (_req, res) => {
  try {
    const { data, error } = await supabase.from("contests").select("*").order("created_at", { ascending: false });
    if (error) return fail(res, error.message, 500);
    return ok(res, { contests: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.post("/contests", async (req, res) => {
  try {
    const {
      titre, description, date_debut, date_fin,
      prix_vote  = VOTE_PRICE_FCFA,
      reward_1st = 50,
      reward_2nd = 30,
      reward_3rd = 20
    } = req.body;

    if (!titre || !date_debut || !date_fin) {
      return fail(res, "titre, date_debut et date_fin sont requis.");
    }
    if (parseFloat(reward_1st) + parseFloat(reward_2nd) + parseFloat(reward_3rd) !== 100) {
      return fail(res, "La somme des récompenses doit être exactement 100%.");
    }
    if (new Date(date_debut) >= new Date(date_fin)) {
      return fail(res, "date_debut doit être antérieure à date_fin.");
    }

    const { data, error } = await supabase.from("contests").insert({
      titre, description, date_debut, date_fin,
      prix_vote, reward_1st, reward_2nd, reward_3rd, statut: "draft"
    }).select().single();

    if (error) return fail(res, error.message, 500);
    return ok(res, { contest: data }, 201);
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.patch("/contests/:id", async (req, res) => {
  try {
    const allowed = ["titre", "description", "date_debut", "date_fin", "prix_vote", "reward_1st", "reward_2nd", "reward_3rd", "statut"];
    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });

    if (!Object.keys(updates).length) return fail(res, "Aucun champ à mettre à jour.");

    if (updates.reward_1st !== undefined || updates.reward_2nd !== undefined || updates.reward_3rd !== undefined) {
      const { data: current } = await supabase.from("contests").select("*").eq("id", req.params.id).single();
      const r1 = parseFloat(updates.reward_1st ?? current.reward_1st);
      const r2 = parseFloat(updates.reward_2nd ?? current.reward_2nd);
      const r3 = parseFloat(updates.reward_3rd ?? current.reward_3rd);
      if (r1 + r2 + r3 !== 100) return fail(res, "La somme des récompenses doit être exactement 100%.");
    }

    if (updates.statut && !["draft", "active", "finished", "cancelled"].includes(updates.statut)) {
      return fail(res, "Statut invalide.");
    }

    const { data, error } = await supabase.from("contests").update(updates).eq("id", req.params.id).select().single();
    if (error) return fail(res, error.message, 500);
    return ok(res, { contest: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.delete("/contests/:id", async (req, res) => {
  try {
    const { data: c } = await supabase.from("contests").select("statut").eq("id", req.params.id).single();
    if (c?.statut === "active") return fail(res, "Impossible de supprimer un concours actif. Terminez-le d'abord.");
    const { error } = await supabase.from("contests").delete().eq("id", req.params.id);
    if (error) return fail(res, error.message, 500);
    return ok(res, { message: "Concours supprimé." });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Candidats CRUD (admin)
adminRouter.get("/candidates", async (req, res) => {
  try {
    const { statut, contest_id, page, limit } = req.query;
    const { offset, limit: lim, page: pg } = paginate(page, limit);

    let query = supabase.from("candidates").select("*", { count: "exact" })
      .order("created_at", { ascending: false }).range(offset, offset + lim - 1);

    if (statut)     query = query.eq("statut", statut);
    if (contest_id) query = query.eq("contest_id", contest_id);

    const { data, error, count } = await query;
    if (error) return fail(res, error.message, 500);
    return ok(res, { candidates: data, total: count, page: pg, limit: lim });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.post("/candidates", async (req, res) => {
  try {
    const { nom, pseudo, contest_id, phone, email, photo_url, bio, reseaux, wallet_disbursement } = req.body;
    if (!nom || !contest_id) return fail(res, "nom et contest_id sont requis.");

    let slug = slugify(pseudo || nom);
    const { count: existingSlug } = await supabase.from("candidates")
      .select("*", { count: "exact", head: true }).like("slug", `${slug}%`);
    if (existingSlug > 0) slug = `${slug}-${Date.now()}`;

    const { data, error } = await supabase.from("candidates").insert({
      nom, pseudo, contest_id, slug,
      phone: phone || null, email: email || null,
      photo_url: photo_url || null, bio: bio || null,
      reseaux: reseaux || {},
      wallet_disbursement: wallet_disbursement || null
    }).select().single();

    if (error) return fail(res, error.message, 500);
    return ok(res, { candidate: data }, 201);
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.patch("/candidates/:id", async (req, res) => {
  try {
    const allowed = ["nom", "pseudo", "phone", "email", "photo_url", "bio", "reseaux", "statut", "wallet_disbursement"];
    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });

    if (updates.statut && !["pending", "validated", "suspended", "rejected"].includes(updates.statut)) {
      return fail(res, "Statut invalide.");
    }

    const { data, error } = await supabase.from("candidates").update(updates).eq("id", req.params.id).select().single();
    if (error) return fail(res, error.message, 500);
    return ok(res, { candidate: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.post("/candidates/:id/validate", async (req, res) => {
  try {
    const { data, error } = await supabase.from("candidates")
      .update({ statut: "validated" }).eq("id", req.params.id).select().single();
    if (error) return fail(res, error.message, 500);
    return ok(res, { candidate: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.post("/candidates/:id/suspend", async (req, res) => {
  try {
    const { reason } = req.body;
    const updates = { statut: "suspended" };
    if (reason) updates.suspension_reason = reason;
    const { data, error } = await supabase.from("candidates").update(updates).eq("id", req.params.id).select().single();
    if (error) return fail(res, error.message, 500);
    return ok(res, { candidate: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.post("/candidates/:id/reject", async (req, res) => {
  try {
    const { reason } = req.body;
    const updates = { statut: "rejected" };
    if (reason) updates.rejection_reason = reason;
    const { data, error } = await supabase.from("candidates").update(updates).eq("id", req.params.id).select().single();
    if (error) return fail(res, error.message, 500);
    return ok(res, { candidate: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.post("/candidates/bulk-validate", async (req, res) => {
  try {
    const { ids, contest_id } = req.body;
    if (ids && !Array.isArray(ids)) return fail(res, "ids doit être un tableau.");

    let query = supabase.from("candidates").update({ statut: "validated" }).eq("statut", "pending");
    if (ids?.length) query = query.in("id", ids);
    else if (contest_id) query = query.eq("contest_id", contest_id);
    else return fail(res, "ids[] ou contest_id requis.");

    const { error, count } = await query;
    if (error) return fail(res, error.message, 500);
    return ok(res, { validated: count, message: `${count} candidat(s) validé(s).` });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.delete("/candidates/:id", async (req, res) => {
  try {
    const { error } = await supabase.from("candidates").delete().eq("id", req.params.id);
    if (error) return fail(res, error.message, 500);
    return ok(res, { message: "Candidat supprimé." });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Définir le wallet_disbursement d'un gagnant
adminRouter.patch("/candidates/:id/wallet", async (req, res) => {
  try {
    const { wallet_disbursement } = req.body;
    if (!wallet_disbursement) return fail(res, "wallet_disbursement requis (ID distribution SingPay).");

    const { data, error } = await supabase.from("candidates")
      .update({ wallet_disbursement }).eq("id", req.params.id).select().single();
    if (error) return fail(res, error.message, 500);
    return ok(res, { candidate: data, message: "Wallet de distribution mis à jour." });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Votes & Paiements
adminRouter.get("/votes", async (req, res) => {
  try {
    const { contest_id, candidate_id, page, limit } = req.query;
    const { offset, limit: lim, page: pg } = paginate(page, limit);

    let query = supabase
      .from("votes")
      .select("*, candidates(nom, pseudo), payments(voter_email, voter_name, voter_phone, montant, moyen_paiement, provider)", { count: "exact" })
      .order("created_at", { ascending: false }).range(offset, offset + lim - 1);

    if (contest_id)   query = query.eq("contest_id", contest_id);
    if (candidate_id) query = query.eq("candidate_id", candidate_id);

    const { data, error, count } = await query;
    if (error) return fail(res, error.message, 500);
    return ok(res, { votes: data, total: count, page: pg, limit: lim });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.get("/payments", async (req, res) => {
  try {
    const { statut, page, limit, contest_id, provider } = req.query;
    const { offset, limit: lim, page: pg } = paginate(page, limit);

    let query = supabase
      .from("payments").select("*, candidates(nom, pseudo)", { count: "exact" })
      .order("created_at", { ascending: false }).range(offset, offset + lim - 1);

    if (statut)     query = query.eq("statut",     statut);
    if (contest_id) query = query.eq("contest_id", contest_id);
    if (provider)   query = query.eq("provider",   provider);

    const { data, error, count } = await query;
    if (error) return fail(res, error.message, 500);
    return ok(res, { payments: data, total: count, page: pg, limit: lim });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Force vérification paiement pending
adminRouter.post("/payments/:id/force-verify", async (req, res) => {
  try {
    const { data: payment } = await supabase.from("payments").select("*").eq("id", req.params.id).single();
    if (!payment) return fail(res, "Paiement introuvable.", 404);
    if (payment.statut === "completed") return ok(res, { alreadyProcessed: true });

    let verification;
    if (payment.singpay_transaction_id) {
      verification = await verifySingPayTransaction(payment.singpay_transaction_id);
    } else if (payment.singpay_reference) {
      verification = await verifySingPayByReference(payment.singpay_reference);
    } else {
      return fail(res, "Aucun identifiant SingPay pour ce paiement.");
    }

    await supabase.from("payments").update({
      singpay_raw_status: verification.rawStatus,
      singpay_raw_result: verification.rawResult,
      montant_confirme:   verification.montant || payment.montant,
      airtel_money_id:    verification.airtelMoneyId || null
    }).eq("id", payment.id);

    if (verification.status === "completed") {
      const result = await creditVotes(payment.id);
      return ok(res, { status: "completed", result });
    }

    if (verification.status === "failed") {
      await supabase.from("payments").update({ statut: "failed", updated_at: new Date().toISOString() })
        .eq("id", payment.id);
    }

    return ok(res, { status: verification.status, rawStatus: verification.rawStatus, rawResult: verification.rawResult });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

//  Récompenses (admin)

/** Simulation — calcule les montants sans envoyer */
adminRouter.get("/rewards/:contestId/preview", async (req, res) => {
  try {
    const result = await distributeRewards(req.params.contestId, { dryRun: true });
    return ok(res, result);
  } catch (err) {
    return fail(res, err.message, 400);
  }
});

/** Déclenche l'envoi réel des récompenses via SingPay Transfer */
adminRouter.post("/rewards/:contestId/distribute", async (req, res) => {
  try {
    const { source_reference } = req.body;

    // Vérification que le concours est bien terminé
    const { data: contest } = await supabase.from("contests").select("statut").eq("id", req.params.contestId).single();
    if (!contest) return fail(res, "Concours introuvable.", 404);
    if (contest.statut !== "finished") {
      return fail(res, "Le concours doit être au statut 'finished' pour distribuer les récompenses.");
    }

    // Vérifier qu'un transfert n'a pas déjà été fait
    const { count: existingTransfers } = await supabase
      .from("reward_transfers").select("*", { count: "exact", head: true })
      .eq("contest_id", req.params.contestId).eq("statut", "sent");

    if (existingTransfers > 0) {
      return fail(res, `${existingTransfers} transfert(s) déjà effectué(s) pour ce concours. Utilisez /rewards/${req.params.contestId}/transfers pour les consulter.`);
    }

    const result = await distributeRewards(req.params.contestId, { sourceReference: source_reference });
    return ok(res, {
      message: "Distribution des récompenses effectuée.",
      ...result
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

/** Liste les transferts de récompenses d'un concours */
adminRouter.get("/rewards/:contestId/transfers", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("reward_transfers")
      .select("*, candidates(nom, pseudo, photo_url, phone)")
      .eq("contest_id", req.params.contestId)
      .order("rank", { ascending: true });

    if (error) return fail(res, error.message, 500);
    return ok(res, { transfers: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

/** Re-tentative d'un transfert échoué */
adminRouter.post("/rewards/transfers/:transferId/retry", async (req, res) => {
  try {
    const { data: transfer, error } = await supabase
      .from("reward_transfers").select("*").eq("id", req.params.transferId).single();

    if (error || !transfer) return fail(res, "Transfert introuvable.", 404);
    if (transfer.statut === "sent" && transfer.is_finish) {
      return ok(res, { message: "Transfert déjà finalisé.", transfer });
    }

    const singpayResult = await singPayTransfer({
      reference:    transfer.singpay_reference,
      disbursement: transfer.wallet_disbursement,
      amount:       transfer.amount
    });

    await supabase.from("reward_transfers").update({
      statut:       "sent",
      is_finish:    singpayResult.isFinish || false,
      raw_response: singpayResult,
      error_message: null,
      updated_at:   new Date().toISOString()
    }).eq("id", req.params.transferId);

    return ok(res, { message: "Ré-tentative de transfert effectuée.", transfer: singpayResult });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

/** Statut d'un transfert SingPay (liste) */
adminRouter.get("/rewards/transfers/:transferId/status", async (req, res) => {
  try {
    const { data: transfer } = await supabase
      .from("reward_transfers").select("*").eq("id", req.params.transferId).single();
    if (!transfer) return fail(res, "Transfert introuvable.", 404);

    // Interrogation live SingPay
    let singpayTransfers;
    try {
      singpayTransfers = await listSingPayTransfers(transfer.singpay_reference);
    } catch (spErr) {
      return ok(res, { transfer, singpay_error: spErr.message });
    }

    return ok(res, { transfer, singpay_transfers: singpayTransfers });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Portefeuille SingPay (admin)

/** Consulter le portefeuille SingPay */
adminRouter.get("/singpay/portefeuille", async (_req, res) => {
  try {
    if (!SINGPAY_PORTEFEUILLE) return fail(res, "SINGPAY_PORTEFEUILLE non configuré.");
    const response = await axios.get(
      `${SINGPAY_BASE_URL}/portefeuille/api/${SINGPAY_PORTEFEUILLE}`,
      { timeout: 15000 }
    );
    return ok(res, { portefeuille: response.data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

/** Mettre à jour la callbackURL du portefeuille SingPay */
adminRouter.put("/singpay/portefeuille/callback", async (req, res) => {
  try {
    const { callbackURL } = req.body;
    if (!callbackURL) return fail(res, "callbackURL requise.");
    if (!SINGPAY_PORTEFEUILLE) return fail(res, "SINGPAY_PORTEFEUILLE non configuré.");

    const response = await axios.put(
      `${SINGPAY_BASE_URL}/portefeuille/api/${SINGPAY_PORTEFEUILLE}`,
      { callbackURL },
      { headers: { "Content-Type": "application/json" }, timeout: 15000 }
    );
    return ok(res, { result: response.data, message: "Callback URL mise à jour." });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

/** Transactions du portefeuille SingPay */
adminRouter.get("/singpay/transactions", async (_req, res) => {
  try {
    if (!SINGPAY_PORTEFEUILLE) return fail(res, "SINGPAY_PORTEFEUILLE non configuré.");
    const response = await axios.get(
      `${SINGPAY_BASE_URL}/transaction/api/search/by-portefeuille/${SINGPAY_PORTEFEUILLE}`,
      { timeout: 15000 }
    );
    return ok(res, { transactions: response.data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Finance

adminRouter.get("/finance/summary", async (req, res) => {
  try {
    const { contest_id } = req.query;

    let query = supabase.from("payments").select("montant, quantite_votes, moyen_paiement, provider, created_at").eq("statut", "completed");
    if (contest_id) query = query.eq("contest_id", contest_id);
    const { data: payments } = await query;

    const totalRevenue = (payments || []).reduce((s, p) => s + p.montant, 0);
    const totalVotes   = (payments || []).reduce((s, p) => s + p.quantite_votes, 0);
    const totalTx      = (payments || []).length;

    const byProvider = {};
    (payments || []).forEach(p => {
      const prov = p.provider || "inconnu";
      if (!byProvider[prov]) byProvider[prov] = { count: 0, revenue: 0 };
      byProvider[prov].count++;
      byProvider[prov].revenue += p.montant;
    });

    let rewards = null;
    if (contest_id) {
      const { data: contest } = await supabase.from("contests")
        .select("reward_1st, reward_2nd, reward_3rd").eq("id", contest_id).single();
      if (contest) {
        rewards = {
          first:  Math.floor((totalRevenue * contest.reward_1st) / 100),
          second: Math.floor((totalRevenue * contest.reward_2nd) / 100),
          third:  Math.floor((totalRevenue * contest.reward_3rd) / 100)
        };
      }
    }

    return ok(res, { totalRevenue, totalVotes, totalTx, rewards, byProvider });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Stats
adminRouter.get("/stats/votes-over-time", async (req, res) => {
  try {
    const { contest_id, granularity = "day" } = req.query;
    let query = supabase.from("votes").select("quantite, created_at");
    if (contest_id) query = query.eq("contest_id", contest_id);
    const { data, error } = await query.order("created_at", { ascending: true });
    if (error) return fail(res, error.message, 500);

    const bucket = {};
    (data || []).forEach(v => {
      const key = granularity === "hour"
        ? v.created_at.slice(0, 13).replace("T", " ") + "h"
        : v.created_at.slice(0, 10);
      bucket[key] = (bucket[key] || 0) + v.quantite;
    });

    return ok(res, { series: Object.entries(bucket).map(([date, votes]) => ({ date, votes })) });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.get("/stats/revenue-over-time", async (req, res) => {
  try {
    const { contest_id, granularity = "day" } = req.query;
    let query = supabase.from("payments").select("montant, created_at").eq("statut", "completed");
    if (contest_id) query = query.eq("contest_id", contest_id);
    const { data, error } = await query.order("created_at", { ascending: true });
    if (error) return fail(res, error.message, 500);

    const bucket = {};
    (data || []).forEach(p => {
      const key = granularity === "hour"
        ? p.created_at.slice(0, 13).replace("T", " ") + "h"
        : p.created_at.slice(0, 10);
      bucket[key] = (bucket[key] || 0) + p.montant;
    });

    return ok(res, { series: Object.entries(bucket).map(([date, revenue]) => ({ date, revenue })) });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.get("/stats/top-voters", async (req, res) => {
  try {
    const { contest_id, limit = 20 } = req.query;
    let query = supabase.from("payments").select("voter_email, voter_name, voter_phone, montant, quantite_votes, provider").eq("statut", "completed");
    if (contest_id) query = query.eq("contest_id", contest_id);
    const { data, error } = await query;
    if (error) return fail(res, error.message, 500);

    const byVoter = {};
    (data || []).forEach(p => {
      const key = p.voter_phone || p.voter_email || "inconnu";
      if (!byVoter[key]) byVoter[key] = { phone: p.voter_phone, email: p.voter_email, name: p.voter_name, votes: 0, spent: 0 };
      byVoter[key].votes += p.quantite_votes;
      byVoter[key].spent += p.montant;
    });

    return ok(res, {
      topVoters: Object.values(byVoter).sort((a, b) => b.votes - a.votes).slice(0, parseInt(limit))
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.get("/stats/candidates", async (req, res) => {
  try {
    const { contest_id } = req.query;
    if (!contest_id) return fail(res, "contest_id requis.");

    const { data: candidates, error } = await supabase
      .from("candidates")
      .select("id, nom, pseudo, slug, photo_url, total_votes, statut, wallet_disbursement")
      .eq("contest_id", contest_id).eq("statut", "validated")
      .order("total_votes", { ascending: false });

    if (error) return fail(res, error.message, 500);

    const totalVotes = (candidates || []).reduce((s, c) => s + (c.total_votes || 0), 0);

    const { data: paymentStats } = await supabase
      .from("payments").select("candidate_id, montant")
      .eq("contest_id", contest_id).eq("statut", "completed");

    const revenueMap = {};
    (paymentStats || []).forEach(p => {
      revenueMap[p.candidate_id] = (revenueMap[p.candidate_id] || 0) + p.montant;
    });

    // Récupération des transferts de récompenses
    const { data: rewardTransfers } = await supabase
      .from("reward_transfers").select("candidate_id, amount, statut, rank")
      .eq("contest_id", contest_id);

    const rewardMap = {};
    (rewardTransfers || []).forEach(t => { rewardMap[t.candidate_id] = t; });

    return ok(res, {
      candidates: (candidates || []).map((c, i) => ({
        ...c,
        position:   i + 1,
        percentage: totalVotes > 0 ? ((c.total_votes / totalVotes) * 100).toFixed(2) : "0.00",
        revenue:    revenueMap[c.id] || 0,
        reward:     rewardMap[c.id] || null
      })),
      totalVotes
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Fraude
adminRouter.get("/fraud", async (req, res) => {
  try {
    const { page, limit } = req.query;
    const { offset, limit: lim, page: pg } = paginate(page, limit);

    const [{ data: logs, count }, { data: flaggedIPs }] = await Promise.all([
      supabase.from("fraud_logs").select("*", { count: "exact" })
        .order("created_at", { ascending: false }).range(offset, offset + lim - 1),
      supabase.from("ip_sessions").select("*").eq("flagged", true)
        .order("vote_count", { ascending: false }).limit(100)
    ]);

    return ok(res, { logs, total: count, flaggedIPs, page: pg, limit: lim });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.post("/fraud/unflag-ip", async (req, res) => {
  try {
    const { ip_address } = req.body;
    if (!ip_address) return fail(res, "ip_address requis.");
    await supabase.from("ip_sessions").update({ flagged: false, vote_count: 0 }).eq("ip_address", ip_address);
    return ok(res, { message: `IP ${ip_address} débloquée.` });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.delete("/fraud/logs", async (req, res) => {
  try {
    const { older_than_days = 90 } = req.body;
    const cutoff = new Date(Date.now() - parseInt(older_than_days) * 86400000).toISOString();
    const { error } = await supabase.from("fraud_logs").delete().lt("created_at", cutoff);
    if (error) return fail(res, error.message, 500);
    return ok(res, { message: `Logs antérieurs à ${older_than_days} jours supprimés.` });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Utilisateurs
adminRouter.get("/users", async (req, res) => {
  try {
    const { page, limit } = req.query;
    const { offset, limit: lim, page: pg } = paginate(page, limit);
    const { data, error, count } = await supabase.from("users")
      .select("*", { count: "exact" }).order("created_at", { ascending: false }).range(offset, offset + lim - 1);
    if (error) return fail(res, error.message, 500);
    return ok(res, { users: data, total: count, page: pg, limit: lim });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.post("/users", async (req, res) => {
  try {
    const { nom, email, role = "voter" } = req.body;
    if (!email) return fail(res, "email requis.");
    if (!isValidEmail(email)) return fail(res, "Email invalide.");
    if (!["voter", "admin"].includes(role)) return fail(res, "Rôle invalide.");
    const { data, error } = await supabase.from("users").insert({ nom, email, role }).select().single();
    if (error) return fail(res, error.message, 500);
    return ok(res, { user: data }, 201);
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.patch("/users/:id", async (req, res) => {
  try {
    const { nom, role } = req.body;
    const updates = {};
    if (nom  !== undefined) updates.nom  = nom;
    if (role !== undefined) {
      if (!["voter", "admin"].includes(role)) return fail(res, "Rôle invalide.");
      updates.role = role;
    }
    if (!Object.keys(updates).length) return fail(res, "Aucun champ à mettre à jour.");
    const { data, error } = await supabase.from("users").update(updates).eq("id", req.params.id).select().single();
    if (error) return fail(res, error.message, 500);
    return ok(res, { user: data });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

adminRouter.delete("/users/:id", async (req, res) => {
  try {
    const { error } = await supabase.from("users").delete().eq("id", req.params.id);
    if (error) return fail(res, error.message, 500);
    return ok(res, { message: "Utilisateur supprimé." });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Maintenance
adminRouter.post("/maintenance/recalculate-votes", async (req, res) => {
  try {
    const { contest_id } = req.body;
    let query = supabase.from("votes").select("candidate_id, quantite");
    if (contest_id) query = query.eq("contest_id", contest_id);
    const { data: allVotes } = await query;

    const totals = {};
    (allVotes || []).forEach(v => {
      totals[v.candidate_id] = (totals[v.candidate_id] || 0) + v.quantite;
    });

    await Promise.all(
      Object.entries(totals).map(([id, total]) =>
        supabase.from("candidates").update({ total_votes: total }).eq("id", id)
      )
    );

    return ok(res, { recalculated: Object.keys(totals).length, message: "Votes recalculés avec succès." });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

/** Sweep des paiements pending expirés — re-vérification via SingPay */
adminRouter.post("/maintenance/sweep-pending-payments", async (req, res) => {
  try {
    const { older_than_minutes = 30 } = req.body;
    const cutoff = new Date(Date.now() - parseInt(older_than_minutes) * 60000).toISOString();

    const { data: pending } = await supabase
      .from("payments")
      .select("id, singpay_transaction_id, singpay_reference")
      .eq("statut", "pending").lt("created_at", cutoff)
      .not("singpay_reference", "is", null).limit(50);

    let completed = 0, failed = 0, skipped = 0;

    for (const p of (pending || [])) {
      try {
        let verification;
        if (p.singpay_transaction_id) {
          verification = await verifySingPayTransaction(p.singpay_transaction_id);
        } else {
          verification = await verifySingPayByReference(p.singpay_reference);
        }

        if (verification.status === "completed") {
          await supabase.from("payments").update({
            singpay_raw_status: verification.rawStatus,
            singpay_raw_result: verification.rawResult,
            montant_confirme:   verification.montant,
            airtel_money_id:    verification.airtelMoneyId || null,
            updated_at:         new Date().toISOString()
          }).eq("id", p.id);
          await creditVotes(p.id);
          completed++;
        } else if (verification.status === "failed") {
          await supabase.from("payments").update({
            statut: "failed", singpay_raw_result: verification.rawResult,
            updated_at: new Date().toISOString()
          }).eq("id", p.id);
          failed++;
        } else {
          skipped++;
        }
      } catch (_) { skipped++; }
    }

    return ok(res, {
      swept: (pending || []).length, completed, failed, skipped,
      message: "Balayage des paiements en attente terminé."
    });
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

// Export CSV
adminRouter.get("/export/votes-csv", async (req, res) => {
  try {
    const { contest_id } = req.query;
    if (!contest_id) return fail(res, "contest_id requis.");

    const { data, error } = await supabase
      .from("votes")
      .select("id, candidate_id, voter_email, voter_phone, quantite, ip_address, created_at, candidates(nom, pseudo), payments(montant, moyen_paiement, provider, voter_name)")
      .eq("contest_id", contest_id).order("created_at", { ascending: false });

    if (error) return fail(res, error.message, 500);

    const header = "id,candidate_nom,candidate_pseudo,voter_name,voter_email,voter_phone,quantite,montant,provider,ip_address,created_at";
    const rows = (data || []).map(v =>
      [
        v.id,
        `"${v.candidates?.nom   || ""}"`,
        `"${v.candidates?.pseudo || ""}"`,
        `"${v.payments?.voter_name || ""}"`,
        v.voter_email || "",
        v.voter_phone || "",
        v.quantite,
        v.payments?.montant || "",
        v.payments?.provider || "",
        v.ip_address || "",
        v.created_at
      ].join(",")
    );

    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="votes_${contest_id}_${Date.now()}.csv"`);
    return res.status(200).send([header, ...rows].join("\n"));
  } catch (err) {
    return fail(res, err.message, 500);
  }
});

//  Montage des routes admin
app.use("/api/admin", adminRouter);

// ─────────────────────────────────────────────
//  Gestion des erreurs
// ─────────────────────────────────────────────
app.use((req, res) => {
  fail(res, `Route introuvable : ${req.method} ${req.originalUrl}`, 404);
});

app.use((err, req, res, _next) => {
  console.error("🔴 Erreur non gérée :", err);
  fail(res, "Erreur interne du serveur.", 500);
});

// ─────────────────────────────────────────────
//  Démarrage
// ─────────────────────────────────────────────
const server = app.listen(PORT, () => {
  console.log(`\n🚀 LlamaBuzz v1.0 — port ${PORT}`);
});

process.on("SIGTERM", () => {
  console.log("📴 SIGTERM reçu — arrêt gracieux...");
  server.close(() => { console.log("✅ Serveur arrêté."); process.exit(0); });
});

process.on("unhandledRejection", (reason) => {
  console.error("🔴 unhandledRejection :", reason);
});

process.on("uncaughtException", (err) => {
  console.error("🔴 uncaughtException :", err);
  process.exit(1);
});

module.exports = app;