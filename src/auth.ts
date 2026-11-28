import crypto from "node:crypto";
import * as vault from "./vault.js";

export const PROFESSIONS = [
  "Student",
  "Working Professional",
  "Business Owner",
  "Homemaker",
  "Other",
] as const;

export const RELATIONSHIPS = [
  "Parent",
  "Sibling",
  "Friend",
  "Spouse",
  "Relative",
  "Other",
] as const;

export interface TrustedContactInput {
  fullName: string;
  relationship: string;
  mobile: string;
}

export interface SignupInput {
  fullName: string;
  mobile: string;
  email: string;
  profession: string;
  password: string;
  confirmPassword: string;
  trustedContacts: [TrustedContactInput, TrustedContactInput];
  consent: boolean;
}

export interface PublicUserSummary {
  userId: string;
  fullName: string;
  profession: string;
  maskedMobile: string;
  maskedEmail: string;
  trustedContacts: Array<{
    name: string;
    relationship: string;
    maskedPhone: string;
  }>;
}

interface StoredUserProfile {
  fullName: string;
  mobile: string;
  email: string;
  profession: string;
  trustedContacts: Array<{
    name: string;
    relationship: string;
    phone: string;
  }>;
}

interface UserRecord {
  userId: string;
  vaultId: string;
  mobileHash: string;
  emailHash: string;
  passwordSalt: string;
  passwordHash: string;
  encryptedProfile: string;
  iv: string;
  authTag: string;
  consentAcceptedAt: string;
  createdAt: string;
}

interface PasswordResetChallenge {
  challengeId: string;
  userId: string;
  channel: "mobile" | "email";
  maskedDestination: string;
  salt: string;
  codeHash: string;
  expiresAt: number;
  attempts: number;
}

// Per-instance CSPRNG key for encrypting stored user profiles at rest
const PROFILE_KEY = crypto.randomBytes(32);
const LOOKUP_SALT = crypto.randomBytes(16).toString("hex");
const DUMMY_PW_SALT = crypto.randomBytes(16).toString("hex");
const DUMMY_PW_HASH = crypto.scryptSync("dummy-constant-time-check", DUMMY_PW_SALT, 64).toString("hex");

const usersById = new Map<string, UserRecord>();
const usersByMobileHash = new Map<string, string>();
const usersByEmailHash = new Map<string, string>();
const resetChallenges = new Map<string, PasswordResetChallenge>();

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function normalizeMobile(raw: string): string | null {
  const cleaned = raw.trim().replace(/[\s\-().]/g, "");
  if (!cleaned) return null;
  // Standard 10-digit Indian mobile -> +91XXXXXXXXXX
  if (/^[6-9]\d{9}$/.test(cleaned)) {
    return `+91${cleaned}`;
  }
  if (/^91[6-9]\d{9}$/.test(cleaned)) {
    return `+${cleaned}`;
  }
  if (/^\+[1-9]\d{7,14}$/.test(cleaned)) {
    return cleaned;
  }
  if (/^[0-9]{10,15}$/.test(cleaned)) {
    return `+${cleaned}`;
  }
  return null;
}

function hashLookup(kind: "mobile" | "email", normalized: string): string {
  return crypto
    .createHmac("sha256", LOOKUP_SALT)
    .update(`${kind}:${normalized.toLowerCase()}`, "utf8")
    .digest("hex");
}

function hashPassword(password: string, salt?: string): { salt: string; hash: string } {
  const pwSalt = salt || crypto.randomBytes(16).toString("hex");
  const pwHash = crypto.scryptSync(password, pwSalt, 64).toString("hex");
  return { salt: pwSalt, hash: pwHash };
}

function verifyPasswordHash(password: string, salt: string, expectedHex: string): boolean {
  const candidate = Buffer.from(crypto.scryptSync(password, salt, 64).toString("hex"), "hex");
  const expected = Buffer.from(expectedHex, "hex");
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

function validatePasswordPair(passwordRaw: string, confirmRaw: string): string {
  const password = typeof passwordRaw === "string" ? passwordRaw : "";
  const confirm = typeof confirmRaw === "string" ? confirmRaw : "";
  if (password.length < 8) {
    throw new Error("Password must be at least 8 characters long.");
  }
  if (password.length > 128) {
    throw new Error("Password must be 128 characters or fewer.");
  }
  if (password !== confirm) {
    throw new Error("Passwords do not match.");
  }
  return password;
}

function encryptProfile(profile: StoredUserProfile): {
  encrypted: string;
  iv: string;
  tag: string;
} {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", PROFILE_KEY, iv);
  const enc = Buffer.concat([
    cipher.update(JSON.stringify(profile), "utf8"),
    cipher.final(),
  ]);
  return {
    encrypted: enc.toString("base64"),
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
  };
}

function decryptProfile(rec: UserRecord): StoredUserProfile {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    PROFILE_KEY,
    Buffer.from(rec.iv, "base64")
  );
  decipher.setAuthTag(Buffer.from(rec.authTag, "base64"));
  const dec = Buffer.concat([
    decipher.update(Buffer.from(rec.encryptedProfile, "base64")),
    decipher.final(),
  ]);
  return JSON.parse(dec.toString("utf8")) as StoredUserProfile;
}

function toPublicSummary(userId: string, p: StoredUserProfile): PublicUserSummary {
  return {
    userId,
    fullName: p.fullName,
    profession: p.profession,
    maskedMobile: vault.maskIdentifier("phone", p.mobile),
    maskedEmail: vault.maskIdentifier("email", p.email),
    trustedContacts: p.trustedContacts.map((tc) => ({
      name: tc.name,
      relationship: tc.relationship,
      maskedPhone: vault.maskIdentifier("phone", tc.phone),
    })),
  };
}

function findUserByIdentifier(identifierRaw: string): {
  userId: string | undefined;
  channel: "mobile" | "email";
} {
  const raw = (identifierRaw || "").trim();
  if (!raw) {
    throw new Error("Please enter your registered mobile number or email address.");
  }
  if (raw.includes("@")) {
    const email = raw.toLowerCase();
    if (!EMAIL_RE.test(email)) {
      throw new Error("Please enter a valid email address.");
    }
    return {
      userId: usersByEmailHash.get(hashLookup("email", email)),
      channel: "email",
    };
  }
  const norm = normalizeMobile(raw);
  if (!norm) {
    throw new Error("Please enter a valid mobile number or email address.");
  }
  return {
    userId: usersByMobileHash.get(hashLookup("mobile", norm)),
    channel: "mobile",
  };
}

export function getPublicUser(userId: string | null): PublicUserSummary | null {
  if (!userId) return null;
  const rec = usersById.get(userId);
  if (!rec) return null;
  return toPublicSummary(userId, decryptProfile(rec));
}

export function registerUser(input: SignupInput): { registered: true; userId: string } {
  const fullName = (input.fullName || "").trim();
  const normMobile = normalizeMobile(input.mobile || "");
  const email = (input.email || "").trim().toLowerCase();
  const profession = (input.profession || "").trim();

  if (fullName.length < 2 || fullName.length > 80) {
    throw new Error("Please enter your full name (2 to 80 characters).");
  }
  if (!normMobile) {
    throw new Error("Please enter a valid 10-digit mobile number (or international format with +).");
  }
  if (!EMAIL_RE.test(email)) {
    throw new Error("Please enter a valid email address.");
  }
  if (!PROFESSIONS.includes(profession as (typeof PROFESSIONS)[number])) {
    throw new Error("Please select a valid profession.");
  }

  const password = validatePasswordPair(input.password, input.confirmPassword);

  if (input.consent !== true) {
    throw new Error("You must give consent to securely store your personal and trusted contact details.");
  }

  if (!Array.isArray(input.trustedContacts) || input.trustedContacts.length !== 2) {
    throw new Error("Exactly two trusted contacts are required.");
  }

  const parsedContacts: StoredUserProfile["trustedContacts"] = [];
  for (let i = 0; i < 2; i++) {
    const tc = input.trustedContacts[i];
    const tcName = (tc?.fullName || "").trim();
    const tcRel = (tc?.relationship || "").trim();
    const tcMob = normalizeMobile(tc?.mobile || "");
    if (tcName.length < 2 || tcName.length > 80) {
      throw new Error(`Trusted Contact ${i + 1}: Please enter a valid full name.`);
    }
    if (!RELATIONSHIPS.includes(tcRel as (typeof RELATIONSHIPS)[number])) {
      throw new Error(`Trusted Contact ${i + 1}: Please select a relationship.`);
    }
    if (!tcMob) {
      throw new Error(`Trusted Contact ${i + 1}: Please enter a valid mobile number.`);
    }
    if (tcMob === normMobile) {
      throw new Error(`Trusted Contact ${i + 1}: Mobile number must differ from your own mobile number.`);
    }
    parsedContacts.push({
      name: tcName,
      relationship: tcRel,
      phone: tcMob,
    });
  }

  if (parsedContacts[0].phone === parsedContacts[1].phone) {
    throw new Error("Trusted Contact 1 and Trusted Contact 2 must have different mobile numbers.");
  }

  const mHash = hashLookup("mobile", normMobile);
  const eHash = hashLookup("email", email);

  if (usersByMobileHash.has(mHash) || usersByEmailHash.has(eHash)) {
    throw new Error("An account with this mobile number or email address is already registered.");
  }

  const { salt: passwordSalt, hash: passwordHash } = hashPassword(password);

  const userId = crypto.randomBytes(8).toString("hex");
  const vaultId = vault.createUserVault(
    userId,
    fullName.split(/\s+/)[0] || fullName,
    parsedContacts.map((c) => ({
      name: c.name,
      relationship: c.relationship,
      phone: c.phone,
    }))
  );

  const enc = encryptProfile({
    fullName,
    mobile: normMobile,
    email,
    profession,
    trustedContacts: parsedContacts,
  });

  const now = new Date().toISOString();
  const record: UserRecord = {
    userId,
    vaultId,
    mobileHash: mHash,
    emailHash: eHash,
    passwordSalt,
    passwordHash,
    encryptedProfile: enc.encrypted,
    iv: enc.iv,
    authTag: enc.tag,
    consentAcceptedAt: now,
    createdAt: now,
  };

  usersById.set(userId, record);
  usersByMobileHash.set(mHash, userId);
  usersByEmailHash.set(eHash, userId);

  return { registered: true, userId };
}

export function loginWithPassword(
  identifierRaw: string,
  passwordRaw: string
): { token: string; user: PublicUserSummary } {
  const { userId } = findUserByIdentifier(identifierRaw);
  const password = typeof passwordRaw === "string" ? passwordRaw : "";
  if (!password) {
    throw new Error("Please enter your password.");
  }

  const rec = userId ? usersById.get(userId) : undefined;
  const salt = rec ? rec.passwordSalt : DUMMY_PW_SALT;
  const expectedHash = rec ? rec.passwordHash : DUMMY_PW_HASH;
  const passwordOk = verifyPasswordHash(password, salt, expectedHash);

  if (!rec || !passwordOk) {
    throw new Error("Invalid email/mobile number or password.");
  }

  const profile = decryptProfile(rec);
  const token = vault.issueUserSessionToken(rec.userId, rec.vaultId);
  return {
    token,
    user: toPublicSummary(rec.userId, profile),
  };
}

export function requestPasswordReset(identifierRaw: string): {
  challengeId: string;
  channel: "mobile" | "email";
  maskedDestination: string;
  expiresInSeconds: number;
  previewCode: string;
} {
  const { userId, channel } = findUserByIdentifier(identifierRaw);
  if (!userId || !usersById.has(userId)) {
    throw new Error("No registered account found for this mobile number or email.");
  }

  // Invalidate any prior active reset challenges for this user
  for (const [cid, ch] of resetChallenges.entries()) {
    if (ch.userId === userId) {
      resetChallenges.delete(cid);
    }
  }

  const rec = usersById.get(userId)!;
  const profile = decryptProfile(rec);
  const maskedDestination =
    channel === "email"
      ? vault.maskIdentifier("email", profile.email)
      : vault.maskIdentifier("phone", profile.mobile);

  const code = String(crypto.randomInt(100000, 1000000));
  const salt = crypto.randomBytes(16).toString("hex");
  const codeHash = crypto
    .createHash("sha256")
    .update(`${salt}:${code}`, "utf8")
    .digest("hex");

  const challengeId = crypto.randomBytes(16).toString("hex");
  resetChallenges.set(challengeId, {
    challengeId,
    userId,
    channel,
    maskedDestination,
    salt,
    codeHash,
    expiresAt: Date.now() + 10 * 60 * 1000,
    attempts: 0,
  });

  return {
    challengeId,
    channel,
    maskedDestination,
    expiresInSeconds: 600,
    previewCode: code,
  };
}

export function verifyAndResetPassword(
  challengeId: string,
  codeRaw: string,
  newPasswordRaw: string,
  confirmPasswordRaw: string
): { reset: true } {
  const challenge = resetChallenges.get((challengeId || "").trim());
  if (!challenge) {
    throw new Error("Password reset session expired or invalid. Please start again.");
  }
  if (Date.now() > challenge.expiresAt) {
    resetChallenges.delete(challenge.challengeId);
    throw new Error("This verification code has expired. Please request a new one.");
  }
  if (challenge.attempts >= 5) {
    resetChallenges.delete(challenge.challengeId);
    throw new Error("Too many incorrect verification attempts. Please request a new code.");
  }

  const cleanCode = (codeRaw || "").trim();
  if (!/^\d{6}$/.test(cleanCode)) {
    challenge.attempts += 1;
    throw new Error("Please enter the 6-digit verification code.");
  }

  const candidateHash = Buffer.from(
    crypto.createHash("sha256").update(`${challenge.salt}:${cleanCode}`, "utf8").digest("hex"),
    "hex"
  );
  const expectedHash = Buffer.from(challenge.codeHash, "hex");

  if (
    candidateHash.length !== expectedHash.length ||
    !crypto.timingSafeEqual(candidateHash, expectedHash)
  ) {
    challenge.attempts += 1;
    throw new Error("Incorrect verification code. Please check and try again.");
  }

  const newPassword = validatePasswordPair(newPasswordRaw, confirmPasswordRaw);

  const rec = usersById.get(challenge.userId);
  if (!rec) {
    resetChallenges.delete(challenge.challengeId);
    throw new Error("Account not found.");
  }

  const { salt, hash } = hashPassword(newPassword);
  rec.passwordSalt = salt;
  rec.passwordHash = hash;

  resetChallenges.delete(challenge.challengeId);
  vault.revokeUserSessions(rec.userId);

  return { reset: true };
}
