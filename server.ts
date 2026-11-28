import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import multer from "multer";

import { analyze } from "./src/analyzer.js";
import * as auth from "./src/auth.js";
import { normalizeAudioMime, transcribeAudio } from "./src/audio.js";
import { extractIdentifiers, imageHash, readText } from "./src/ocr_utils.js";
import { buildReport } from "./src/report.js";
import * as vault from "./src/vault.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const MAX_AUDIO_BYTES = 12 * 1024 * 1024;
const TX_RE = /^0x[0-9a-fA-F]{64}$/;

const app = express();
app.use(express.json({ limit: "2mb" }));
app.use("/static", express.static(path.join(__dirname, "static")));

const imageUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_IMAGE_BYTES },
});

const audioUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_AUDIO_BYTES },
});

function getCtx(req: express.Request) {
  return vault.resolveVaultFromToken(req.headers.authorization);
}

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/login", (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/signup", (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/health", (_req, res) => {
  res.json({ app: "SheShield", status: "running" });
});

/* ---------- Registration & Password Authentication ---------- */
app.post("/auth/signup", (req, res) => {
  try {
    const result = auth.registerUser(req.body || {});
    res.status(201).json(result);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "Could not create account.";
    const status = msg.includes("already registered") ? 409 : 400;
    res.status(status).json({ detail: msg });
  }
});

app.post("/auth/login", (req, res) => {
  try {
    const identifier = typeof req.body?.identifier === "string" ? req.body.identifier : "";
    const password = typeof req.body?.password === "string" ? req.body.password : "";
    const session = auth.loginWithPassword(identifier, password);
    res.json(session);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "Invalid email/mobile number or password.";
    res.status(401).json({ detail: msg });
  }
});

app.post("/auth/forgot-password/request", (req, res) => {
  try {
    const identifier = typeof req.body?.identifier === "string" ? req.body.identifier : "";
    const challenge = auth.requestPasswordReset(identifier);
    res.json(challenge);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "Could not start password reset.";
    const status = msg.includes("No registered account") ? 404 : 400;
    res.status(status).json({ detail: msg });
  }
});

app.post("/auth/forgot-password/reset", (req, res) => {
  try {
    const challengeId = typeof req.body?.challengeId === "string" ? req.body.challengeId : "";
    const code = typeof req.body?.code === "string" ? req.body.code : "";
    const newPassword = typeof req.body?.newPassword === "string" ? req.body.newPassword : "";
    const confirmPassword =
      typeof req.body?.confirmPassword === "string" ? req.body.confirmPassword : "";
    const result = auth.verifyAndResetPassword(challengeId, code, newPassword, confirmPassword);
    res.json(result);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : "Could not reset password.";
    res.status(400).json({ detail: msg });
  }
});

app.post("/auth/logout", (req, res) => {
  vault.lockToken(req.headers.authorization);
  res.json({ loggedOut: true });
});

app.get("/auth/me", (req, res) => {
  const ctx = getCtx(req);
  const user = auth.getPublicUser(ctx.userId);
  if (!user) {
    return res.json({ authenticated: false, user: null });
  }
  return res.json({ authenticated: true, user });
});

/* ---------- Analysis & Transcription ---------- */
app.post("/analyze", (req, res) => {
  const ctx = getCtx(req);
  const text = typeof req.body?.text === "string" ? req.body.text : "";
  const result = analyze(text);
  const identifiers = extractIdentifiers(text);
  const identifierLinks = vault.annotateIdentifierLinks(
    ctx.vaultId,
    identifiers,
    ctx.optInCommunity
  );
  vault.recordAnalysisTelemetry(
    result.findings.map((f) => f.category),
    result.language,
    "text"
  );
  res.json({
    ...result,
    identifiers,
    identifier_links: identifierLinks,
  });
});

app.post("/analyze-image", (req, res) => {
  imageUpload.single("file")(req, res, async (err) => {
    if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({ detail: "Image is too large (max 8 MB)." });
    }
    if (err) {
      return res.status(400).json({ detail: "Could not read this image." });
    }
    const file = req.file;
    if (!file || !(file.mimetype || "").startsWith("image/")) {
      return res.status(400).json({ detail: "Please upload an image file (PNG or JPG)." });
    }
    const data = file.buffer;
    if (data.length > MAX_IMAGE_BYTES) {
      return res.status(413).json({ detail: "Image is too large (max 8 MB)." });
    }

    let text = "";
    try {
      text = await readText(data);
    } catch (ocrErr) {
      console.error("OCR error:", ocrErr);
      return res.status(503).json({
        detail: "OCR engine could not process this image right now.",
      });
    }

    const sha = imageHash(data);
    if (!text) {
      return res.json({
        text: "",
        image_sha256: sha,
        identifiers: {},
        identifier_links: [],
        analysis: null,
      });
    }

    const ctx = getCtx(req);
    const identifiers = extractIdentifiers(text);
    const analysis = analyze(text);
    const identifierLinks = vault.annotateIdentifierLinks(
      ctx.vaultId,
      identifiers,
      ctx.optInCommunity
    );
    vault.recordAnalysisTelemetry(
      analysis.findings.map((f) => f.category),
      analysis.language,
      "image"
    );

    return res.json({
      text,
      image_sha256: sha,
      identifiers,
      identifier_links: identifierLinks,
      analysis: {
        ...analysis,
        identifiers,
        identifier_links: identifierLinks,
      },
    });
  });
});

app.post("/analyze-audio", (req, res) => {
  audioUpload.single("file")(req, res, async (err) => {
    if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
      return res.status(413).json({ detail: "Audio file is too large (max 12 MB)." });
    }
    if (err) {
      return res.status(400).json({ detail: "Could not read this audio file." });
    }
    const file = req.file;
    const normalizedMime = file ? normalizeAudioMime(file.mimetype, file.originalname) : null;
    if (!file || !normalizedMime) {
      return res.status(400).json({
        detail: "Please upload an audio file (MP3, WAV, M4A, OGG, AAC, FLAC, or WebM).",
      });
    }
    const data = file.buffer;
    if (!data || data.length === 0) {
      return res.status(400).json({
        detail: "This audio file is empty. Please record or upload a valid voice note.",
      });
    }
    const sha = imageHash(data);

    let transcript = "";
    try {
      transcript = await transcribeAudio(data, normalizedMime, file.originalname);
    } catch (aiErr: unknown) {
      const msg =
        aiErr instanceof Error ? aiErr.message : "Voice transcription failed.";
      const status =
        msg.includes("GEMINI_API_KEY") ? 503
        : msg.includes("quota") || msg.includes("429") ? 429
        : msg.includes("could not be decoded") || msg.includes("empty") ? 400
        : 502;
      return res.status(status).json({ detail: msg });
    }

    if (!transcript) {
      return res.json({
        text: "",
        audio_sha256: sha,
        identifiers: {},
        identifier_links: [],
        analysis: null,
      });
    }

    const ctx = getCtx(req);
    const identifiers = extractIdentifiers(transcript);
    const analysis = analyze(transcript);
    const identifierLinks = vault.annotateIdentifierLinks(
      ctx.vaultId,
      identifiers,
      ctx.optInCommunity
    );
    vault.recordAnalysisTelemetry(
      analysis.findings.map((f) => f.category),
      analysis.language,
      "audio"
    );

    return res.json({
      text: transcript,
      audio_sha256: sha,
      identifiers,
      identifier_links: identifierLinks,
      analysis: {
        ...analysis,
        identifiers,
        identifier_links: identifierLinks,
      },
    });
  });
});

/* ---------- Vault Sessions, PIN & Hardening ---------- */
app.get("/vault/session", (req, res) => {
  const ctx = getCtx(req);
  res.json({
    vaultId: ctx.vaultId,
    label: ctx.label,
    isPinProtected: ctx.isAuthenticatedPinVault,
    optInCommunity: ctx.optInCommunity,
    directory: vault.listPinVaultDirectory(),
    trustedContact: vault.getTrustedContact(ctx.vaultId),
    trustedContacts: vault.getTrustedContacts(ctx.vaultId),
    user: auth.getPublicUser(ctx.userId),
    alerts: vault.getAlerts(ctx.vaultId),
    nciiStatus: vault.getNciiStatus(),
  });
});

app.post("/vault/create-pin", (req, res) => {
  const label = typeof req.body?.label === "string" ? req.body.label : "";
  const pin = typeof req.body?.pin === "string" ? req.body.pin : "";
  try {
    const created = vault.createPinVault(label, pin);
    res.json(created);
  } catch (e: unknown) {
    res.status(400).json({ detail: e instanceof Error ? e.message : "Could not create PIN vault." });
  }
});

app.post("/vault/unlock", (req, res) => {
  const vaultId = typeof req.body?.vaultId === "string" ? req.body.vaultId : "";
  const pin = typeof req.body?.pin === "string" ? req.body.pin : "";
  try {
    const session = vault.unlockPinVault(vaultId, pin);
    res.json(session);
  } catch (e: unknown) {
    res.status(401).json({ detail: e instanceof Error ? e.message : "Incorrect PIN." });
  }
});

app.post("/vault/lock", (req, res) => {
  vault.lockToken(req.headers.authorization);
  res.json({ locked: true });
});

app.post("/vault/community-opt-in", (req, res) => {
  const ctx = getCtx(req);
  if (!ctx.userId && !ctx.isAuthenticatedPinVault) {
    return res.status(401).json({ detail: "Please sign in to manage cross-user matching settings." });
  }
  const optIn = Boolean(req.body?.optIn);
  if (optIn && req.body?.consentAccepted !== true) {
    return res.status(400).json({
      detail: "Explicit consent is required before enabling anonymous cross-user identifier matching.",
    });
  }
  const updated = vault.setCommunityOptIn(ctx.vaultId, optIn);
  res.json({ optInCommunity: updated });
});

app.post("/vault/panic-wipe", (req, res) => {
  const ctx = getCtx(req);
  const result = vault.panicWipe(ctx.vaultId);
  res.json(result);
});

/* ---------- Vault Evidence CRUD & Verification ---------- */
app.post("/vault", (req, res) => {
  const ctx = getCtx(req);
  const text = typeof req.body?.text === "string" ? req.body.text : "";
  const r = analyze(text);
  const ids = extractIdentifiers(text);
  res.json(
    vault.add(ctx.vaultId, text, r.severity, r.score, {
      categories: r.findings.map((f) => f.category),
      language: r.language,
      identifiers: ids,
    })
  );
});

app.post("/vault/image", (req, res) => {
  const ctx = getCtx(req);
  const text = typeof req.body?.text === "string" ? req.body.text : "";
  const imageSha256 = typeof req.body?.image_sha256 === "string" ? req.body.image_sha256 : "";
  const audioSha256 = typeof req.body?.audio_sha256 === "string" ? req.body.audio_sha256 : "";
  const rawIds =
    req.body?.identifiers && typeof req.body.identifiers === "object"
      ? req.body.identifiers
      : extractIdentifiers(text);

  const r = analyze(text);
  const parts: string[] = [text.trim()];
  if (imageSha256) parts.push(`[screenshot sha256: ${imageSha256}]`);
  if (audioSha256) parts.push(`[voice-note sha256: ${audioSha256}]`);

  const ids: string[] = [];
  for (const [kind, values] of Object.entries(rawIds as Record<string, unknown>)) {
    if (!Array.isArray(values)) continue;
    for (const v of values) {
      const str =
        v && typeof v === "object" && "number" in v
          ? String((v as { number?: unknown }).number ?? "")
          : String(v ?? "");
      if (str) {
        ids.push(`${kind}=${str}`);
      }
    }
  }
  if (ids.length > 0) {
    parts.push(`[identifiers: ${ids.join(", ")}]`);
  }

  res.json(
    vault.add(ctx.vaultId, parts.join("\n"), r.severity, r.score, {
      categories: r.findings.map((f) => f.category),
      language: r.language,
      identifiers: extractIdentifiers(text),
    })
  );
});

app.get("/vault", (req, res) => {
  const ctx = getCtx(req);
  res.json(vault.listAll(ctx.vaultId));
});

app.get("/vault/verify", (req, res) => {
  const ctx = getCtx(req);
  res.json(vault.verifyAll(ctx.vaultId));
});

app.get("/vault/latest-hash", (req, res) => {
  const ctx = getCtx(req);
  res.json({ hash: vault.latestHash(ctx.vaultId) });
});

/* ---------- Blockchain Anchor ---------- */
app.post("/anchor", (req, res) => {
  const ctx = getCtx(req);
  const txHash = typeof req.body?.tx_hash === "string" ? req.body.tx_hash : "";
  const vaultHash = typeof req.body?.vault_hash === "string" ? req.body.vault_hash : "";
  if (!TX_RE.test(txHash)) {
    return res.status(400).json({ detail: "Invalid transaction hash." });
  }
  res.json(vault.addAnchor(ctx.vaultId, txHash, vaultHash));
});

app.get("/anchor", (req, res) => {
  const ctx = getCtx(req);
  res.json({ anchor: vault.getLatestAnchor(ctx.vaultId) });
});

/* ---------- StopNCII-style Local Hash-Matching ---------- */
app.post("/ncii/register", (req, res) => {
  const ctx = getCtx(req);
  const sha256 = typeof req.body?.sha256 === "string" ? req.body.sha256 : "";
  const dhash = typeof req.body?.dhash === "string" ? req.body.dhash : "";
  if (!/^[0-9a-fA-F]{64}$/.test(sha256)) {
    return res.status(400).json({ detail: "Valid 64-char SHA-256 hash is required." });
  }
  const result = vault.registerNciiHash(ctx.vaultId, sha256, dhash);
  res.json(result);
});

app.post("/ncii/check", (req, res) => {
  const sha256 = typeof req.body?.sha256 === "string" ? req.body.sha256 : "";
  const dhash = typeof req.body?.dhash === "string" ? req.body.dhash : "";
  res.json(vault.checkNciiHash(sha256, dhash));
});

app.get("/ncii/status", (_req, res) => {
  res.json(vault.getNciiStatus());
});

/* ---------- Trusted Contact & Zero-Content Alerts ---------- */
app.get("/vault/trusted-contact", (req, res) => {
  const ctx = getCtx(req);
  res.json({
    contact: vault.getTrustedContact(ctx.vaultId),
    alerts: vault.getAlerts(ctx.vaultId),
  });
});

app.post("/vault/trusted-contact", (req, res) => {
  const ctx = getCtx(req);
  const name = typeof req.body?.name === "string" ? req.body.name : "";
  const phone = typeof req.body?.phone === "string" ? req.body.phone : "";
  const email = typeof req.body?.email === "string" ? req.body.email : "";
  if (!name.trim() || (!phone.trim() && !email.trim())) {
    return res.status(400).json({
      detail: "Provide a contact name and at least a phone number or email.",
    });
  }
  const saved = vault.setTrustedContact(ctx.vaultId, { name, phone, email });
  res.json({ contact: saved });
});

app.post("/alerts/send", (req, res) => {
  const ctx = getCtx(req);
  const evidenceHash =
    typeof req.body?.evidence_hash === "string"
      ? req.body.evidence_hash
      : vault.latestHash(ctx.vaultId) || "";
  const severity = typeof req.body?.severity === "string" ? req.body.severity : "high";
  const receipt = vault.sendTrustedAlert(ctx.vaultId, { evidenceHash, severity });
  res.json({ receipt });
});

/* ---------- Harasser Linking & Repeat Identifier Intelligence ---------- */
app.get("/harasser-intelligence", (req, res) => {
  const ctx = getCtx(req);
  if (!ctx.userId && !ctx.isAuthenticatedPinVault) {
    return res.status(401).json({ detail: "Please sign in to view Harasser Intelligence for your vault." });
  }
  res.json(vault.getHarasserIntelligence(ctx.vaultId));
});

/* ---------- Anonymized Impact Metrics for Judges ---------- */
app.get("/impact", (_req, res) => {
  res.json(vault.getImpactMetrics());
});

/* ---------- Pre-filled PDF Complaint Report ---------- */
app.get("/report", async (req, res) => {
  try {
    const ctx = getCtx(req);
    const latestAnchor = vault.getLatestAnchor(ctx.vaultId);
    const tx = latestAnchor ? latestAnchor.tx_hash : null;
    const pdf = await buildReport(
      vault.listAllWithPrev(ctx.vaultId),
      vault.verifyAll(ctx.vaultId),
      tx
    );
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", 'inline; filename="SheShield_Complaint_Report.pdf"');
    res.send(pdf);
  } catch (err) {
    console.error("PDF error:", err);
    res.status(500).json({ detail: "Could not build PDF report." });
  }
});

const PORT = Number(process.env.PORT) || 3000;
app.listen(PORT, "0.0.0.0", () => {
  console.log(`SheShield server running on http://0.0.0.0:${PORT}`);
});
