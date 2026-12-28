import crypto from 'crypto';
import type { NextFunction, Request, Response } from 'express';
import type { SafeUser, User, UserRole } from './types.ts';

const EPHEMERAL_FALLBACK_SECRET = crypto.randomBytes(32).toString('hex');

function getTokenSecret(): string {
  const configured = process.env['JWT_SECRET'];
  return configured && configured.length >= 16 ? configured : EPHEMERAL_FALLBACK_SECRET;
}

export function hashPassword(password: string, existingSalt?: string): { hash: string; salt: string } {
  const salt = existingSalt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash: derived, salt };
}

export function verifyPassword(password: string, hash: string, salt: string): boolean {
  const candidate = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, 'hex');
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

interface TokenPayload {
  sub: string;
  role: UserRole;
  iat: number;
  exp: number;
}

function base64UrlEncode(input: string): string {
  return Buffer.from(input, 'utf8').toString('base64url');
}

function base64UrlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

export function signToken(user: Pick<User, 'id' | 'role'>): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: TokenPayload = {
    sub: user.id,
    role: user.role,
    iat: now,
    exp: now + 60 * 60 * 24 * 7, // 7 days
  };
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64UrlEncode(JSON.stringify(payload));
  const signature = crypto
    .createHmac('sha256', getTokenSecret())
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${signature}`;
}

export function verifyToken(token: string): TokenPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, body, signature] = parts;
    const expectedSig = crypto
      .createHmac('sha256', getTokenSecret())
      .update(`${header}.${body}`)
      .digest('base64url');
    const a = Buffer.from(signature, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const parsed = JSON.parse(base64UrlDecode(body)) as TokenPayload;
    if (!parsed.sub || !parsed.role || typeof parsed.exp !== 'number') return null;
    if (parsed.exp < Math.floor(Date.now() / 1000)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function toSafeUser(user: User): SafeUser {
  return {
    id: user.id,
    name: user.name,
    phone: user.phone,
    email: user.email,
    role: user.role,
    preferredLanguage: user.preferredLanguage,
    isDemo: user.isDemo,
    createdAt: user.createdAt,
  };
}

// In-memory OTP challenge store (6-digit OTPs with 5-minute TTL and max 5 attempts)
interface OtpChallenge {
  codeHash: string;
  salt: string;
  expiresAt: number;
  attempts: number;
}

const otpChallenges = new Map<string, OtpChallenge>();

export function issueOtp(phone: string): { code: string; expiresInSec: number } {
  const code = String(crypto.randomInt(100000, 999999));
  const { hash, salt } = hashPassword(code);
  otpChallenges.set(phone, {
    codeHash: hash,
    salt,
    expiresAt: Date.now() + 5 * 60 * 1000,
    attempts: 0,
  });
  return { code, expiresInSec: 300 };
}

export function verifyOtpChallenge(phone: string, code: string): { ok: boolean; error?: string } {
  const challenge = otpChallenges.get(phone);
  if (!challenge) {
    return { ok: false, error: 'OTP not requested or already used. Please request a new OTP.' };
  }
  if (Date.now() > challenge.expiresAt) {
    otpChallenges.delete(phone);
    return { ok: false, error: 'OTP expired. Please request a new OTP.' };
  }
  if (challenge.attempts >= 5) {
    otpChallenges.delete(phone);
    return { ok: false, error: 'Too many invalid attempts. Please request a new OTP.' };
  }
  challenge.attempts += 1;
  const valid = verifyPassword(code.trim(), challenge.codeHash, challenge.salt);
  if (!valid) {
    return { ok: false, error: 'Invalid OTP code. Please try again.' };
  }
  otpChallenges.delete(phone);
  return { ok: true };
}

export interface AuthRequest extends Request {
  auth?: {
    userId: string;
    role: UserRole;
  };
}

export function extractBearer(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  return token.length > 0 ? token : null;
}

export function requireAuth(req: AuthRequest, res: Response, next: NextFunction): void {
  const token = extractBearer(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  const payload = verifyToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  req.auth = { userId: payload.sub, role: payload.role };
  next();
}

export function optionalAuth(req: AuthRequest, _res: Response, next: NextFunction): void {
  const token = extractBearer(req);
  if (token) {
    const payload = verifyToken(token);
    if (payload) {
      req.auth = { userId: payload.sub, role: payload.role };
    }
  }
  next();
}

export function requireRole(...roles: UserRole[]) {
  return (req: AuthRequest, res: Response, next: NextFunction): void => {
    if (!req.auth) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (!roles.includes(req.auth.role)) {
      res.status(403).json({ error: 'You do not have permission to perform this action.' });
      return;
    }
    next();
  };
}
