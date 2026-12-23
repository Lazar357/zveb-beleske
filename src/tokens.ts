import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import jwt from "jsonwebtoken";
import { config } from "./config.ts";
import * as repo from "./repo.ts";

export interface AccessClaims {
  userId: number;
  email: string;
}

const ISSUER = "zveb-beleske";
const csrfKey = createHmac("sha256", config.jwtSecret)
  .update("csrf-kljuc")
  .digest();

export function signAccessToken(userId: number, email: string): string {
  return jwt.sign({ email }, config.jwtSecret, {
    algorithm: "HS256",
    expiresIn: config.accessTtlSec,
    subject: String(userId),
    jwtid: randomUUID(),
    issuer: ISSUER,
  });
}

export function verifyAccessToken(token: string): AccessClaims | null {
  try {
    const p = jwt.verify(token, config.jwtSecret, {
      algorithms: ["HS256"],
      issuer: ISSUER,
    }) as jwt.JwtPayload;
    if (typeof p.sub !== "string" || typeof p.email !== "string") return null;
    return { userId: Number(p.sub), email: p.email };
  } catch {
    return null;
  }
}

const hashToken = (t: string) => createHash("sha256").update(t).digest("hex");

export function issueRefreshToken(userId: number): string {
  const token = randomBytes(32).toString("base64url");
  repo.storeRefreshToken(
    hashToken(token),
    userId,
    Math.floor(Date.now() / 1000) + config.refreshTtlSec,
  );
  return token;
}

export function revokeRefresh(token: string) {
  repo.revokeRefreshToken(hashToken(token));
}

// na osnovu vazeceg refresh tokena izdaje novi access token
export function refreshSession(
  refreshToken: string,
): { accessToken: string; claims: AccessClaims } | null {
  const userId = repo.findValidRefreshToken(hashToken(refreshToken));
  if (userId === null) return null;
  const user = repo.findUserById(userId);
  if (!user) return null;
  return {
    accessToken: signAccessToken(user.id, user.email),
    claims: { userId: user.id, email: user.email },
  };
}

export const csrfTokenFor = (refreshToken: string) =>
  createHmac("sha256", csrfKey).update(refreshToken).digest("hex");

export function isValidCsrf(refreshToken: string, supplied: unknown): boolean {
  if (typeof supplied !== 'string') return false;
  const a = Buffer.from(csrfTokenFor(refreshToken));
  const b = Buffer.from(supplied);
  return a.length === b.length && timingSafeEqual(a, b);
}