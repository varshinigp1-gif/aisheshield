import crypto from "node:crypto";
import { extractIdentifiers, type Identifiers } from "./ocr_utils.js";

export interface EvidenceRecord {
  id: number;
  created_at: string;
  content: string;
  severity: string;
  score: number;
  hash: string;
  prev_hash: string;
  categories: string[];
  language: string;
}

export interface PublicEvidenceRecord {
  id: number;
  created_at: string;
  content: string;
  severity: string;
  score: number;
  hash: string;
  categories: string[];
  language: string;
  links: IdentifierLinkMatch[];
}

export interface IdentifierLinkMatch {
  kind: string;
  value: string;
  sha256: string;
  vault_count: number;
  community_count: number;
  flagged: boolean;
  signal: string | null;
}

export interface AnchorRecord {
  tx_hash: string;
  vault_hash: string;
  created_at: string;
}

export interface TrustedContact {
  name: string;
  relationship?: string;
  phone: string;
  email?: string;
}

export interface AlertReceipt {
  id: number;
  sent_at: string;
  recipient_name: string;
  recipient_masked: string;
  evidence_hash: string;
  severity: string;
  share_text: string;
}

export interface NciiEntry {
  id: number;
  sha256: string;
  dhash: string;
  created_at: string;
  vault_id: string;
}

export type VerifyResult =
  | { ok: true; items_checked: number }
  | { ok: false; tampered_at_id: number };

interface StoredEncryptedRecord {
  id: number;
  created_at: string;
  encrypted_content: string;
  iv: string;
  auth_tag: string;
  severity: string;
  score: number;
  hash: string;
  prev_hash: string;
  categories: string[];
  language: string;
  identifier_hashes: Array<{ kind: string; sha256: string; value_masked: string }>;
}

interface VaultBucket {
  id: string;
  label: string;
  user_id: string | null;
  is_pin_protected: boolean;
  pin_hash: string | null;
  pin_salt: string | null;
  enc_key: Buffer;
  next_id: number;
  records: StoredEncryptedRecord[];
  anchors: AnchorRecord[];
  trusted_contacts: TrustedContact[];
  alerts: AlertReceipt[];
  opt_in_community: boolean;
}

const vaults = new Map<string, VaultBucket>();
const sessionTokens = new Map<string, { vaultId: string; userId: string | null }>();
const IDENTIFIER_HMAC_KEY = crypto.randomBytes(32);
const communityIndex = new Map<
  string,
  { kind: string; contributors: Map<string, string> }
>();
const nciiRegistry: NciiEntry[] = [];
let nextNciiId = 1;
let nextAlertId = 1;

const impactCounters = {
  total_analyzed: 0,
  total_images_ocr: 0,
  total_audio_transcribed: 0,
  by_threat_type: {
    blackmail: 0,
    threat: 0,
    stalking: 0,
    sexual_harassment: 0,
    coercion: 0,
    abuse: 0,
  } as Record<string, number>,
  by_language: {
    English: 0,
    "Hinglish / Hindi": 0,
    "Kanglish / Kannada": 0,
    Mixed: 0,
  } as Record<string, number>,
  trusted_alerts_sent: 0,
};

function getOrCreateDefaultVault(): VaultBucket {
  let v = vaults.get("default");
  if (!v) {
    v = {
      id: "default",
      label: "Quick Vault",
      user_id: null,
      is_pin_protected: false,
      pin_hash: null,
      pin_salt: null,
      enc_key: crypto.randomBytes(32),
      next_id: 1,
      records: [],
      anchors: [],
      trusted_contacts: [],
      alerts: [],
      opt_in_community: false,
    };
    vaults.set("default", v);
  }
  return v;
}

function getVault(vaultId: string): VaultBucket {
  if (vaultId === "default") return getOrCreateDefaultVault();
  const v = vaults.get(vaultId);
  if (!v) throw new Error("Vault not found or locked.");
  return v;
}

function computeHash(ts: string, content: string, prev: string): string {
  return crypto
    .createHash("sha256")
    .update(`${ts}|${content}|${prev}`, "utf8")
    .digest("hex");
}

function encryptContent(plaintext: string, key: Buffer): { encrypted: string; iv: string; tag: string } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    encrypted: enc.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
  };
}

function decryptContent(rec: StoredEncryptedRecord, key: Buffer): string {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(rec.iv, "base64")
  );
  decipher.setAuthTag(Buffer.from(rec.auth_tag, "base64"));
  const dec = Buffer.concat([
    decipher.update(Buffer.from(rec.encrypted_content, "base64")),
    decipher.final(),
  ]);
  return dec.toString("utf8");
}

export function maskIdentifier(kind: string, value: string): string {
  if (value.length <= 4) return "****";
  if (kind === "phone") return `${value.slice(0, 4)}••••${value.slice(-2)}`;
  if (kind === "upi" || kind === "email") {
    const [u, d] = value.split("@");
    return `${(u || "").slice(0, 2)}•••@${d || ""}`;
  }
  return `${value.slice(0, 3)}•••${value.slice(-2)}`;
}

function hashIdentifierKey(kind: string, norm: string): string {
  return crypto
    .createHmac("sha256", IDENTIFIER_HMAC_KEY)
    .update(`${kind}:${norm}`, "utf8")
    .digest("hex");
}

function normalizeIdentifiers(ids: Identifiers): Array<{ kind: string; value: string; sha256: string }> {
  const out: Array<{ kind: string; value: string; sha256: string }> = [];
  const seen = new Set<string>();
  const push = (kind: string, raw: string) => {
    const norm = raw.trim().toLowerCase();
    if (!norm) return;
    const key = `${kind}:${norm}`;
    if (seen.has(key)) return;
    seen.add(key);
    const sha256 = hashIdentifierKey(kind, norm);
    out.push({ kind, value: raw.trim(), sha256 });
  };

  for (const ph of ids.phones || []) {
    if (ph.number) push("phone", ph.number);
  }
  for (const u of ids.upi_ids || []) push("upi", u);
  for (const e of ids.emails || []) push("email", e);
  for (const h of ids.handles || []) push("handle", h);
  for (const u of ids.urls || []) push("url", u);
  return out;
}

export function createUserVault(
  userId: string,
  label: string,
  trustedContacts: TrustedContact[]
): string {
  const vaultId = `u_${userId}`;
  vaults.set(vaultId, {
    id: vaultId,
    label: `${label}'s Vault`,
    user_id: userId,
    is_pin_protected: false,
    pin_hash: null,
    pin_salt: null,
    enc_key: crypto.randomBytes(32),
    next_id: 1,
    records: [],
    anchors: [],
    trusted_contacts: trustedContacts.map((c) => ({ ...c })),
    alerts: [],
    opt_in_community: false,
  });
  return vaultId;
}

export function issueUserSessionToken(userId: string, vaultId: string): string {
  const token = crypto.randomBytes(32).toString("hex");
  sessionTokens.set(token, { vaultId, userId });
  return token;
}

export function revokeUserSessions(userId: string): void {
  for (const [tok, sess] of sessionTokens.entries()) {
    if (sess.userId === userId) {
      sessionTokens.delete(tok);
    }
  }
}

export function recordAnalysisTelemetry(
  categories: string[],
  language: string,
  source: "text" | "image" | "audio"
): void {
  impactCounters.total_analyzed += 1;
  if (source === "image") impactCounters.total_images_ocr += 1;
  if (source === "audio") impactCounters.total_audio_transcribed += 1;
  for (const c of categories) {
    if (c in impactCounters.by_threat_type) {
      impactCounters.by_threat_type[c] += 1;
    }
  }
  if (language in impactCounters.by_language) {
    impactCounters.by_language[language] += 1;
  }
}

export function resolveVaultFromToken(authHeader: string | undefined): {
  vaultId: string;
  userId: string | null;
  isAuthenticatedPinVault: boolean;
  label: string;
  optInCommunity: boolean;
} {
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    const sess = sessionTokens.get(token);
    if (sess && vaults.has(sess.vaultId)) {
      const v = vaults.get(sess.vaultId)!;
      return {
        vaultId: sess.vaultId,
        userId: sess.userId,
        isAuthenticatedPinVault: v.is_pin_protected,
        label: v.label,
        optInCommunity: v.opt_in_community,
      };
    }
  }
  const def = getOrCreateDefaultVault();
  return {
    vaultId: "default",
    userId: null,
    isAuthenticatedPinVault: false,
    label: def.label,
    optInCommunity: def.opt_in_community,
  };
}

export function createPinVault(label: string, pin: string): {
  vaultId: string;
  label: string;
  token: string;
} {
  const cleanPin = pin.trim();
  if (!/^\d{4,8}$/.test(cleanPin)) {
    throw new Error("PIN must be 4 to 8 digits.");
  }
  const cleanLabel = (label || "Private Vault").trim().slice(0, 40) || "Private Vault";
  const vaultId = `v_${crypto.randomBytes(6).toString("hex")}`;
  const salt = crypto.randomBytes(16).toString("hex");
  const pinHash = crypto.scryptSync(cleanPin, salt, 64).toString("hex");
  const encKey = crypto.scryptSync(cleanPin, `${salt}:aes`, 32);

  vaults.set(vaultId, {
    id: vaultId,
    label: cleanLabel,
    user_id: null,
    is_pin_protected: true,
    pin_hash: pinHash,
    pin_salt: salt,
    enc_key: encKey,
    next_id: 1,
    records: [],
    anchors: [],
    trusted_contacts: [],
    alerts: [],
    opt_in_community: false,
  });

  const token = crypto.randomBytes(32).toString("hex");
  sessionTokens.set(token, { vaultId, userId: null });
  return { vaultId, label: cleanLabel, token };
}

export function unlockPinVault(vaultId: string, pin: string): {
  vaultId: string;
  label: string;
  token: string;
} {
  const v = vaults.get(vaultId);
  if (!v || !v.is_pin_protected || !v.pin_hash || !v.pin_salt) {
    throw new Error("Private vault not found.");
  }
  const derived = crypto.scryptSync(pin.trim(), v.pin_salt, 64);
  const expected = Buffer.from(v.pin_hash, "hex");
  if (derived.length !== expected.length || !crypto.timingSafeEqual(derived, expected)) {
    throw new Error("Incorrect PIN.");
  }
  const token = crypto.randomBytes(32).toString("hex");
  sessionTokens.set(token, { vaultId, userId: v.user_id });
  return { vaultId: v.id, label: v.label, token };
}

export function lockToken(authHeader: string | undefined): void {
  if (authHeader && authHeader.startsWith("Bearer ")) {
    sessionTokens.delete(authHeader.slice(7).trim());
  }
}

export function listPinVaultDirectory(): Array<{ vaultId: string; label: string; count: number }> {
  const out: Array<{ vaultId: string; label: string; count: number }> = [];
  for (const v of vaults.values()) {
    if (v.is_pin_protected) {
      out.push({ vaultId: v.id, label: v.label, count: v.records.length });
    }
  }
  return out;
}

function formatKindLabel(kind: string): string {
  if (kind === "upi") return "UPI ID";
  if (kind === "phone") return "phone number";
  if (kind === "email") return "email address";
  if (kind === "handle") return "social media handle";
  return "link";
}

function countExternalContributors(
  sha256: string,
  ownVaultId: string,
  includeCommunity: boolean
): { count: number; timestamps: string[] } {
  if (!includeCommunity) return { count: 0, timestamps: [] };
  const entry = communityIndex.get(sha256);
  if (!entry) return { count: 0, timestamps: [] };
  let count = 0;
  const timestamps: string[] = [];
  for (const [k, ts] of entry.contributors.entries()) {
    if (!k.startsWith(`${ownVaultId}:`)) {
      count += 1;
      timestamps.push(ts);
    }
  }
  return { count, timestamps };
}

export function setCommunityOptIn(vaultId: string, optIn: boolean): boolean {
  const v = getVault(vaultId);
  v.opt_in_community = optIn;
  if (optIn) {
    for (const rec of v.records) {
      for (const ih of rec.identifier_hashes) {
        let entry = communityIndex.get(ih.sha256);
        if (!entry) {
          entry = { kind: ih.kind, contributors: new Map() };
          communityIndex.set(ih.sha256, entry);
        }
        entry.contributors.set(`${vaultId}:${rec.id}`, rec.created_at);
      }
    }
  } else {
    for (const [sha, entry] of communityIndex.entries()) {
      for (const k of Array.from(entry.contributors.keys())) {
        if (k.startsWith(`${vaultId}:`)) entry.contributors.delete(k);
      }
      if (entry.contributors.size === 0) communityIndex.delete(sha);
    }
  }
  return v.opt_in_community;
}

export function annotateIdentifierLinks(
  vaultId: string,
  ids: Identifiers,
  includeCommunity: boolean
): IdentifierLinkMatch[] {
  const v = getVault(vaultId);
  const norm = normalizeIdentifiers(ids);

  const localCounts = new Map<string, number>();
  for (const rec of v.records) {
    const recSeen = new Set<string>();
    for (const ih of rec.identifier_hashes) {
      if (recSeen.has(ih.sha256)) continue;
      recSeen.add(ih.sha256);
      localCounts.set(ih.sha256, (localCounts.get(ih.sha256) ?? 0) + 1);
    }
  }

  return norm.map((item) => {
    const vaultCount = localCounts.get(item.sha256) ?? 0;
    const ext = countExternalContributors(item.sha256, vaultId, includeCommunity);
    const totalCount = vaultCount + ext.count;
    const kindLabel = formatKindLabel(item.kind);

    let signal: string | null = null;
    if (totalCount >= 2) {
      signal = `This ${kindLabel} was seen in ${totalCount} reports.`;
    } else if (ext.count === 1) {
      signal = `This ${kindLabel} was seen in 1 opted-in report.`;
    } else if (vaultCount === 1) {
      signal = `Already present in 1 saved vault entry.`;
    }

    return {
      kind: item.kind,
      value: item.value,
      sha256: item.sha256,
      vault_count: vaultCount,
      community_count: ext.count,
      flagged: totalCount >= 2,
      signal,
    };
  });
}

export function add(
  vaultId: string,
  content: string,
  severity: string,
  score: number,
  meta: {
    categories?: string[];
    language?: string;
    identifiers?: Identifiers;
  } = {}
): {
  id: number;
  created_at: string;
  severity: string;
  score: number;
  hash: string;
} {
  const v = getVault(vaultId);
  const last = v.records.length > 0 ? v.records[v.records.length - 1] : null;
  const prev = last ? last.hash : "GENESIS";
  const ts = new Date().toISOString();
  const hash = computeHash(ts, content, prev);
  const enc = encryptContent(content, v.enc_key);

  const normIds = meta.identifiers
    ? normalizeIdentifiers(meta.identifiers).map((i) => ({
        kind: i.kind,
        sha256: i.sha256,
        value_masked: maskIdentifier(i.kind, i.value),
      }))
    : [];

  const recId = v.next_id++;
  const stored: StoredEncryptedRecord = {
    id: recId,
    created_at: ts,
    encrypted_content: enc.encrypted,
    iv: enc.iv,
    auth_tag: enc.tag,
    severity,
    score,
    hash,
    prev_hash: prev,
    categories: meta.categories || [],
    language: meta.language || "English",
    identifier_hashes: normIds,
  };
  v.records.push(stored);

  if (v.opt_in_community) {
    for (const ih of normIds) {
      let entry = communityIndex.get(ih.sha256);
      if (!entry) {
        entry = { kind: ih.kind, contributors: new Map() };
        communityIndex.set(ih.sha256, entry);
      }
      entry.contributors.set(`${vaultId}:${recId}`, ts);
    }
  }

  return {
    id: recId,
    created_at: ts,
    severity,
    score,
    hash,
  };
}

export function listAll(vaultId: string): PublicEvidenceRecord[] {
  const v = getVault(vaultId);
  const localCounts = new Map<string, number>();
  for (const r of v.records) {
    for (const ih of r.identifier_hashes) {
      localCounts.set(ih.sha256, (localCounts.get(ih.sha256) ?? 0) + 1);
    }
  }

  return v.records
    .slice()
    .sort((a, b) => a.id - b.id)
    .map((r) => {
      let content = "";
      try {
        content = decryptContent(r, v.enc_key);
      } catch {
        content = "[Encrypted record could not be decrypted]";
      }
      const links: IdentifierLinkMatch[] = r.identifier_hashes.map((ih) => {
        const vc = localCounts.get(ih.sha256) ?? 1;
        const ext = countExternalContributors(ih.sha256, vaultId, v.opt_in_community);
        const total = vc + ext.count;
        const kindLabel = formatKindLabel(ih.kind);
        let signal: string | null = null;
        if (total >= 2) {
          signal = `This ${kindLabel} was seen in ${total} reports.`;
        }
        return {
          kind: ih.kind,
          value: ih.value_masked,
          sha256: ih.sha256,
          vault_count: vc,
          community_count: ext.count,
          flagged: total >= 2,
          signal,
        };
      });
      return {
        id: r.id,
        created_at: r.created_at,
        content,
        severity: r.severity,
        score: r.score,
        hash: r.hash,
        categories: r.categories,
        language: r.language,
        links,
      };
    });
}

export interface HarasserIntelItem {
  kind: "phone" | "upi" | "handle" | "email";
  kind_label: string;
  value: string;
  masked_value: string;
  own_reports_count: number;
  external_reports_count: number;
  total_reports: number;
  first_seen_at: string;
  last_reported_at: string;
  status: "Repeated Identifier Detected" | "Single Report";
  frequency_tier: "high" | "repeat" | "single";
  signal: string | null;
  own_record_refs: Array<{ id: number; created_at: string; severity: string }>;
}

export function getHarasserIntelligence(vaultId: string): {
  opt_in_community: boolean;
  disclaimer: string;
  summary: {
    total_repeated: number;
    total_tracked: number;
    by_kind: { phone: number; upi: number; handle: number; email: number };
  };
  repeated_identifiers: HarasserIntelItem[];
  all_identifiers: HarasserIntelItem[];
} {
  const v = getVault(vaultId);
  const TRACKED_KINDS = new Set(["phone", "upi", "handle", "email"]);

  interface Bucket {
    kind: "phone" | "upi" | "handle" | "email";
    value: string;
    sha256: string;
    refs: Map<number, { id: number; created_at: string; severity: string }>;
    timestamps: string[];
  }

  const buckets = new Map<string, Bucket>();

  for (const r of v.records) {
    let rawText = "";
    try {
      rawText = decryptContent(r, v.enc_key);
    } catch {
      rawText = "";
    }
    const cleanText = rawText
      .split("\n")
      .filter(
        (l) =>
          !l.startsWith("[screenshot sha256:") &&
          !l.startsWith("[voice-note sha256:") &&
          !l.startsWith("[identifiers:")
      )
      .join("\n");

    const extracted = extractIdentifiers(cleanText);
    const normalized = normalizeIdentifiers(extracted).filter((item) =>
      TRACKED_KINDS.has(item.kind)
    );

    const seenInRecord = new Set<string>();
    for (const item of normalized) {
      seenInRecord.add(item.sha256);
      let b = buckets.get(item.sha256);
      if (!b) {
        b = {
          kind: item.kind as Bucket["kind"],
          value: item.value,
          sha256: item.sha256,
          refs: new Map(),
          timestamps: [],
        };
        buckets.set(item.sha256, b);
      }
      if (!b.refs.has(r.id)) {
        b.refs.set(r.id, { id: r.id, created_at: r.created_at, severity: r.severity });
        b.timestamps.push(r.created_at);
      }
    }

    // Fallback for any tracked hashes already attached on the record
    for (const ih of r.identifier_hashes) {
      if (!TRACKED_KINDS.has(ih.kind) || seenInRecord.has(ih.sha256)) continue;
      let b = buckets.get(ih.sha256);
      if (!b) {
        b = {
          kind: ih.kind as Bucket["kind"],
          value: ih.value_masked,
          sha256: ih.sha256,
          refs: new Map(),
          timestamps: [],
        };
        buckets.set(ih.sha256, b);
      }
      if (!b.refs.has(r.id)) {
        b.refs.set(r.id, { id: r.id, created_at: r.created_at, severity: r.severity });
        b.timestamps.push(r.created_at);
      }
    }
  }

  const allItems: HarasserIntelItem[] = [];
  for (const b of buckets.values()) {
    const ext = countExternalContributors(b.sha256, vaultId, v.opt_in_community);
    const ownCount = b.refs.size;
    const totalReports = ownCount + ext.count;
    const allTs = [...b.timestamps, ...ext.timestamps].sort();
    const firstSeen = allTs[0] || "";
    const lastSeen = allTs[allTs.length - 1] || "";

    const kindDisplay =
      b.kind === "upi"
        ? "UPI ID"
        : b.kind === "phone"
        ? "Phone"
        : b.kind === "handle"
        ? "Social Handle"
        : "Email";

    const isRepeated = totalReports >= 2;
    const tier: HarasserIntelItem["frequency_tier"] =
      totalReports >= 5 ? "high" : isRepeated ? "repeat" : "single";

    allItems.push({
      kind: b.kind,
      kind_label: kindDisplay,
      value: b.value,
      masked_value: maskIdentifier(b.kind, b.value),
      own_reports_count: ownCount,
      external_reports_count: ext.count,
      total_reports: totalReports,
      first_seen_at: firstSeen,
      last_reported_at: lastSeen,
      status: isRepeated ? "Repeated Identifier Detected" : "Single Report",
      frequency_tier: tier,
      signal: isRepeated ? `This ${formatKindLabel(b.kind)} was seen in ${totalReports} reports.` : null,
      own_record_refs: Array.from(b.refs.values()).sort((a, c) => c.id - a.id),
    });
  }

  allItems.sort((a, b) => {
    if (b.total_reports !== a.total_reports) return b.total_reports - a.total_reports;
    return b.last_reported_at.localeCompare(a.last_reported_at);
  });

  const repeated = allItems.filter((i) => i.total_reports >= 2);
  const byKind = { phone: 0, upi: 0, handle: 0, email: 0 };
  for (const item of repeated) {
    byKind[item.kind] += 1;
  }

  return {
    opt_in_community: v.opt_in_community,
    disclaimer: "Repeated identifiers indicate reported associations, not verified criminal activity.",
    summary: {
      total_repeated: repeated.length,
      total_tracked: allItems.length,
      by_kind: byKind,
    },
    repeated_identifiers: repeated,
    all_identifiers: allItems,
  };
}

export function listAllWithPrev(vaultId: string): EvidenceRecord[] {
  const v = getVault(vaultId);
  return v.records
    .slice()
    .sort((a, b) => a.id - b.id)
    .map((r) => ({
      id: r.id,
      created_at: r.created_at,
      content: decryptContent(r, v.enc_key),
      severity: r.severity,
      score: r.score,
      hash: r.hash,
      prev_hash: r.prev_hash,
      categories: r.categories,
      language: r.language,
    }));
}

export function verifyAll(vaultId: string): VerifyResult {
  const v = getVault(vaultId);
  const ordered = v.records.slice().sort((a, b) => a.id - b.id);
  let prev = "GENESIS";
  for (const row of ordered) {
    let plaintext = "";
    try {
      plaintext = decryptContent(row, v.enc_key);
    } catch {
      return { ok: false, tampered_at_id: row.id };
    }
    if (
      row.prev_hash !== prev ||
      computeHash(row.created_at, plaintext, row.prev_hash) !== row.hash
    ) {
      return { ok: false, tampered_at_id: row.id };
    }
    prev = row.hash;
  }
  return { ok: true, items_checked: ordered.length };
}

export function latestHash(vaultId: string): string | null {
  const v = getVault(vaultId);
  if (v.records.length === 0) return null;
  const last = v.records.reduce((acc, r) => (r.id > acc.id ? r : acc), v.records[0]);
  return last.hash;
}

export function addAnchor(vaultId: string, txHash: string, vaultHash: string): AnchorRecord {
  const v = getVault(vaultId);
  const rec: AnchorRecord = {
    tx_hash: txHash,
    vault_hash: vaultHash,
    created_at: new Date().toISOString(),
  };
  v.anchors.push(rec);
  return rec;
}

export function getLatestAnchor(vaultId: string): AnchorRecord | null {
  const v = getVault(vaultId);
  return v.anchors.length > 0 ? v.anchors[v.anchors.length - 1] : null;
}

export function setTrustedContact(vaultId: string, contact: TrustedContact): TrustedContact {
  const v = getVault(vaultId);
  const clean: TrustedContact = {
    name: contact.name.trim().slice(0, 60),
    relationship: contact.relationship?.trim().slice(0, 30) || "Trusted Contact",
    phone: contact.phone.trim().slice(0, 30),
    email: (contact.email || "").trim().slice(0, 80),
  };
  if (v.trusted_contacts.length === 0) {
    v.trusted_contacts.push(clean);
  } else {
    v.trusted_contacts[0] = clean;
  }
  return clean;
}

export function getTrustedContacts(vaultId: string): TrustedContact[] {
  return getVault(vaultId).trusted_contacts.map((c) => ({
    name: c.name,
    relationship: c.relationship,
    phone: maskIdentifier("phone", c.phone),
    email: c.email ? maskIdentifier("email", c.email) : "",
  }));
}

export function getTrustedContact(vaultId: string): TrustedContact | null {
  const list = getTrustedContacts(vaultId);
  return list.length > 0 ? list[0] : null;
}

export function sendTrustedAlert(
  vaultId: string,
  payload: { evidenceHash: string; severity: string }
): AlertReceipt {
  const v = getVault(vaultId);
  const contacts = v.trusted_contacts;
  const recipientName =
    contacts.length > 0
      ? contacts.map((c) => c.name).join(" & ")
      : "Women's Helpline / Trusted Contact";
  const recipientMasked =
    contacts.length > 0
      ? contacts
          .map((c) =>
            c.phone
              ? maskIdentifier("phone", c.phone)
              : c.email
              ? maskIdentifier("email", c.email)
              : "Contact"
          )
          .join(", ")
      : "Helpline 181 / Local Share";

  const ts = new Date().toISOString();
  const shortH = payload.evidenceHash
    ? `${payload.evidenceHash.slice(0, 12)}...${payload.evidenceHash.slice(-8)}`
    : "pending";
  const shareText =
    `[SheShield Safety Alert] ${recipientName}: I received a ${payload.severity.toUpperCase()} severity threat/harassment message at ${ts}. ` +
    `Tamper-evident proof hash: ${shortH}. (No message content is included in this alert. Please check in with me.)`;

  const receipt: AlertReceipt = {
    id: nextAlertId++,
    sent_at: ts,
    recipient_name: recipientName,
    recipient_masked: recipientMasked,
    evidence_hash: payload.evidenceHash || "",
    severity: payload.severity || "high",
    share_text: shareText,
  };
  v.alerts.push(receipt);
  impactCounters.trusted_alerts_sent += 1;
  return receipt;
}

export function getAlerts(vaultId: string): AlertReceipt[] {
  return getVault(vaultId).alerts.slice().reverse();
}

function hammingHex64(a: string, b: string): number {
  if (!a || !b || a.length !== b.length) return 64;
  let dist = 0;
  for (let i = 0; i < a.length; i++) {
    const x = parseInt(a[i], 16) ^ parseInt(b[i], 16);
    if (Number.isNaN(x)) return 64;
    dist += ((x >> 0) & 1) + ((x >> 1) & 1) + ((x >> 2) & 1) + ((x >> 3) & 1);
  }
  return dist;
}

export function registerNciiHash(
  vaultId: string,
  sha256: string,
  dhash: string
): { entry: NciiEntry; already_protected: boolean } {
  const cleanSha = sha256.trim().toLowerCase();
  const cleanDhash = dhash.trim().toLowerCase();
  const existing = nciiRegistry.find(
    (e) => e.sha256 === cleanSha || (cleanDhash && hammingHex64(e.dhash, cleanDhash) <= 4)
  );
  if (existing) {
    return { entry: existing, already_protected: true };
  }
  const entry: NciiEntry = {
    id: nextNciiId++,
    sha256: cleanSha,
    dhash: cleanDhash,
    created_at: new Date().toISOString(),
    vault_id: vaultId,
  };
  nciiRegistry.push(entry);
  return { entry, already_protected: false };
}

export function checkNciiHash(
  sha256: string,
  dhash: string
): { matched: boolean; match_type: "exact" | "perceptual" | null; distance?: number } {
  const cleanSha = sha256.trim().toLowerCase();
  const cleanDhash = dhash.trim().toLowerCase();
  for (const e of nciiRegistry) {
    if (cleanSha && e.sha256 === cleanSha) {
      return { matched: true, match_type: "exact", distance: 0 };
    }
    if (cleanDhash && e.dhash) {
      const dist = hammingHex64(e.dhash, cleanDhash);
      if (dist <= 6) {
        return { matched: true, match_type: "perceptual", distance: dist };
      }
    }
  }
  return { matched: false, match_type: null };
}

export function getNciiStatus(): { protected_count: number } {
  return { protected_count: nciiRegistry.length };
}

export function panicWipe(vaultId: string): { wiped: boolean } {
  const v = vaults.get(vaultId);
  if (v) {
    v.records = [];
    v.anchors = [];
    v.alerts = [];
    v.enc_key.fill(0);
    v.enc_key = crypto.randomBytes(32);

    for (const [sha, entry] of communityIndex.entries()) {
      for (const k of Array.from(entry.contributors.keys())) {
        if (k.startsWith(`${vaultId}:`)) entry.contributors.delete(k);
      }
      if (entry.contributors.size === 0) communityIndex.delete(sha);
    }

    for (let i = nciiRegistry.length - 1; i >= 0; i--) {
      if (nciiRegistry[i].vault_id === vaultId) {
        nciiRegistry.splice(i, 1);
      }
    }

    if (v.is_pin_protected) {
      vaults.delete(vaultId);
      for (const [tok, sess] of sessionTokens.entries()) {
        if (sess.vaultId === vaultId) sessionTokens.delete(tok);
      }
    }
  }
  return { wiped: true };
}

export function getImpactMetrics(): {
  total_analyzed: number;
  total_saved: number;
  total_images_ocr: number;
  total_audio_transcribed: number;
  by_threat_type: Record<string, number>;
  by_language: Record<string, number>;
  integrity: {
    verified_items: number;
    intact_items: number;
    tampered_items: number;
    intact_percentage: number;
  };
  harasser_rings_detected: number;
  stopncii_protected_hashes: number;
  trusted_alerts_sent: number;
  blockchain_anchors: number;
  active_pin_vaults: number;
} {
  let totalSaved = 0;
  let intactItems = 0;
  let tamperedItems = 0;
  let totalAnchors = 0;
  let activePinVaults = 0;

  const localIdMap = new Map<string, number>();

  for (const v of vaults.values()) {
    if (v.is_pin_protected) activePinVaults += 1;
    totalSaved += v.records.length;
    totalAnchors += v.anchors.length;

    const res = verifyAll(v.id);
    if (res.ok) {
      intactItems += res.items_checked;
    } else {
      const idx = v.records.findIndex((r) => r.id === res.tampered_at_id);
      const okBefore = idx >= 0 ? idx : 0;
      intactItems += okBefore;
      tamperedItems += v.records.length - okBefore;
    }

    for (const r of v.records) {
      for (const ih of r.identifier_hashes) {
        localIdMap.set(ih.sha256, (localIdMap.get(ih.sha256) ?? 0) + 1);
      }
    }
  }

  let ringCount = 0;
  for (const count of localIdMap.values()) {
    if (count >= 2) ringCount += 1;
  }
  for (const entry of communityIndex.values()) {
    if (entry.contributors.size >= 2 && (localIdMap.get(entry.kind) ?? 0) < 2) {
      ringCount += 1;
    }
  }

  const verifiedItems = intactItems + tamperedItems;
  const intactPct = verifiedItems === 0 ? 100 : Math.round((intactItems / verifiedItems) * 100);

  return {
    total_analyzed: impactCounters.total_analyzed,
    total_saved: totalSaved,
    total_images_ocr: impactCounters.total_images_ocr,
    total_audio_transcribed: impactCounters.total_audio_transcribed,
    by_threat_type: { ...impactCounters.by_threat_type },
    by_language: { ...impactCounters.by_language },
    integrity: {
      verified_items: verifiedItems,
      intact_items: intactItems,
      tampered_items: tamperedItems,
      intact_percentage: intactPct,
    },
    harasser_rings_detected: ringCount,
    stopncii_protected_hashes: nciiRegistry.length,
    trusted_alerts_sent: impactCounters.trusted_alerts_sent,
    blockchain_anchors: totalAnchors,
    active_pin_vaults: activePinVaults,
  };
}
