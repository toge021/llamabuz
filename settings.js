"use strict";

/**
 * LlamaBuzz — Configuration centralisée (serveur uniquement).
 * Aucun .env : paramètres, clés API et secrets vivent ici. Ne jamais servir ce fichier au frontend.
 * La structure de la base de données se trouve dans schema.sql.
 */


const MIN = 60 * 1000;

const settings = {
  app: { name: "LlamaBuzz", version: "2.0.0" },

  server: {
    port: 3002,
    nodeEnv: "production",
    baseUrl: "https://llamabuz.site",
    trustProxy: 1,
    jsonLimit: "1mb"
  },

  // Origines autorisées (CORS + Socket.IO + contrôle anti-CSRF). Ajoutez ici toute origine de frontend.
  cors: {
    allowedOrigins: ["https://llamabuz.site", "https://www.llamabuz.site"],
    allowNoOrigin: true
  },

  supabase: {
    url: "https://fsfjrnexleoriiecpcow.supabase.co",
    serviceKey: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImZzZmpybmV4bGVvcmlpZWNwY293Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc5NjQxNzc5MCwiZXhwIjoyMTExOTkzNzkwfQ.ot-HHY0zIQ4-j_QqgT-FF9q_xqZIlwst7Ei08o0MPjQ"
  },

  google: {
    clientId: "757646367175-eo0bcv4p2j193utbo57lfhe4jv200nkk.apps.googleusercontent.com",
    tokenInfoUrl: "https://oauth2.googleapis.com/tokeninfo",
    issuers: ["accounts.google.com", "https://accounts.google.com"],
    timeoutMs: 15000,
    reauthMaxAgeSeconds: 300
  },

  session: {
    cookieName: "lb_sid",
    secret: "xlrIHGTXCvPq3YY/PKauLfPdxHSDO2knvOegizqmzYWiON2Enk5hf4JKycGRunvj",
    ttlDays: 365,
    touchIntervalSeconds: 300,
    sameSite: "lax",
    secure: true,
    domain: null,
    maxActivePerUser: 15
  },

  admin: {
    // Superadministrateur principal : compte Google
    superAdminEmails: ["lionel9bc@gmail.com"],
    permissions: [
      "dashboard.view", "contests.manage", "candidates.moderate",
      "payments.view", "payments.manage", "payments.force",
      "withdrawals.manage", "finance.view", "finance.manage",
      "fraud.manage", "users.view", "users.moderate", "users.delete",
      "sessions.manage", "ipbans.manage", "support.manage", "tombolas.manage",
      "maintenance.run", "export.data", "audit.view"
    ]
  },

  rateLimits: {
    general:       { windowMs: 15 * MIN, max: 600 },
    auth:          { windowMs: 15 * MIN, max: 30 },
    vote:          { windowMs: 5 * MIN, max: 25 },
    candidate:     { windowMs: 60 * MIN, max: 10 },
    admin:         { windowMs: 15 * MIN, max: 1000 },
    chat:          { windowMs: MIN, max: 30 },
    upload:        { windowMs: 10 * MIN, max: 30 },
    withdrawal:    { windowMs: 60 * MIN, max: 5 },
    payment:       { windowMs: MIN, max: 30 },
    socketMessage: { windowMs: 10 * 1000, max: 8 }
  },

  uploads: {
    imgbbApiKey: "c73aa9f8ffccc42ba7e6d5e90b2d6900",
    imgbbApiUrl: "https://api.imgbb.com/1/upload",
    maxFileSizeBytes: 10 * 1024 * 1024,
    maxFiles: 10,
    allowedMimeTypes: ["image/jpeg", "image/png", "image/webp", "image/gif"],
    timeoutMs: 30000
  },

  mobileMoney: { networks: ["airtel", "moov"] },

  payments: {
    currency: "FCFA",
    statuses: ["pending", "completed", "failed", "cancelled"],
    reuseWindowMinutes: 10,
    moneyFusion: {
      payUrl: "https://pay.moneyfusion.net/Llamabuz/a2a88e8eec7d8a19/pay/",
      // Vérification serveur directe du statut d'une transaction (doc Money Fusion)
      statusUrl: "https://www.pay.moneyfusion.net/paiementNotif/",
      webhookPath: "/api/payments/webhook",
      timeoutMs: 20000,
      requireServerVerification: true,
      allowedWebhookIps: [],
      amountToleranceFcfa: 0
    },
    reconciliation: {
      enabled: true,
      intervalMinutes: 5,
      minAgeMinutes: 3,
      maxAgeHours: 24,
      batchSize: 50,
      orphanMinutes: 15
    }
  },

  votes: {
    defaultPriceFcfa: 200,
    minQuantity: 1,
    maxQuantity: 10000,
    maxPerUserPerDay: 20000,
    maxPendingPerUser: 5,
    ipWindowMinutes: 60,
    ipMaxVotesPerWindow: 150,
    allowSelfVote: true
  },

  contests: {
    statuses: ["draft", "active", "finished", "cancelled"],
    defaultRewardSplit: [50, 30, 20]
  },

  candidacies: {
    statuses: ["pending", "validated", "suspended", "rejected"],
    nameMin: 2, nameMax: 80,
    pseudoMin: 2, pseudoMax: 40,
    bioMax: 1000,
    maxSocialLinks: 10
  },

  tombolas: {
    statuses: ["draft", "active", "finished", "cancelled"],
    participationStatuses: ["pending", "paid", "failed", "cancelled"],
    maxTicketsPerPurchase: 100,
    maxPendingPerUser: 5
  },

  withdrawals: {
    statuses: ["pending", "approved", "rejected", "paid"],
    minAmountFcfa: 500,
    maxPendingPerUser: 3,
    requireReauth: true,
    phoneChangeCooldownHours: 24
  },

  support: {
    statuses: ["pending", "in_progress", "closed"],
    maxMessageLength: 2000,
    maxOpenConversationsPerUser: 5,
    subjectMax: 120
  },

  users: { statuses: ["active", "suspended", "banned"] },
  profile: { nameMax: 80, bioMax: 500 },
  pagination: { defaultLimit: 50, maxLimit: 200 },
  fraud: { retentionDays: 90 },
};

module.exports = settings;

