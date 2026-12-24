import type { NextFunction, Request, Response } from "express";
import { config } from "../config.ts";
import { messagePage } from "../views.ts";
import {
  csrfTokenFor,
  isValidCsrf,
  issueRefreshToken,
  refreshSession,
  signAccessToken,
  verifyAccessToken,
} from "../tokens.ts";
import { ref } from "node:process";

export const ACCESS_COOKIE = "access_token";
export const REFRESH_COOKIE = "refresh_token";

export interface AuthContext {
  userId: number;
  email: string;
  viaCookie: boolean;
}
export const authOf = (res: Response) => res.locals.auth as AuthContext;

const cookieBase = {
  httpOnly: true,
  sameSite: "strict" as const,
  path: "/",
};

function setAccessCookie(res: Response, token: string) {
  res.cookie(ACCESS_COOKIE, token, {
    ...cookieBase,
    maxAge: config.accessTtlSec * 1000,
  });
}

export function startSession(
  res: Response,
  user: { id: number; email: string },
) {
  const accessToken = signAccessToken(user.id, user.email);
  const refreshToken = issueRefreshToken(user.id);
  setAccessCookie(res, accessToken);
  res.cookie(REFRESH_COOKIE, refreshToken, {
    ...cookieBase,
    maxAge: config.refreshTtlSec * 1000,
  });
  return accessToken;
}

export function endSessionCookies(res: Response) {
  res.clearCookie(ACCESS_COOKIE, cookieBase);
  res.clearCookie(REFRESH_COOKIE, cookieBase);
}

export function renewAccessCookie(res: Response, token: string) {
  setAccessCookie(res, token);
}

const cookieOf = (req: Request, name: string): string | undefined => {
  const v = req.cookies?.[name];
  return typeof v === "string" ? v : undefined;
};

export function apiAuth(req: Request, res: Response, next: NextFunction) {
  const header = req.get("authorization");
  if (header?.startsWith("Bearer")) {
    const claims = verifyAccessToken(header.slice(7));
    if (!claims) {
      res.status(401).json({ error: "Neispravan ili istekao token" });
      return;
    }
    res.locals.auth = { ...claims, viaCookie: true } satisfies AuthContext;
    next();
  }
}

export function htmlAuth(req: Request, res: Response, next: NextFunction) {
  const refresh = cookieOf(req, REFRESH_COOKIE);
  const access = cookieOf(req, ACCESS_COOKIE);
  let claims = access ? verifyAccessToken(access) : null;
  if (!claims && refresh) {
    const renewed = refreshSession(refresh);
    if (renewed) {
      claims = renewed.claims;
      renewAccessCookie(res, renewed.accessToken);
    }
  }
  if (!claims || !refresh) {
    res.redirect(303, "/login");
    return;
  }
  res.locals.auth = { ...claims, viaCookie: true } satisfies AuthContext;
  res.locals.csrf = csrfTokenFor(refresh);
  next();
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function csrfProtect(req: Request, res: Response, next: NextFunction) {
    if (SAFE_METHODS.has(req.method) || !authOf(res).viaCookie) {
        next();
        return;
    }
    const refresh = cookieOf(req,REFRESH_COOKIE)
    const supplied = req.body?._csrf ?? req.get('x-csrf-token');
    if (!refresh || !isValidCsrf(refresh, supplied)) {
        if (req.originalUrl.startsWith('/api')) res.status(403).json({ error: 'Neispravan CSRF token'});
        else res.status(403).type('html').send(messagePage('Zabranjeno', 'Neispravan CSRF token'))
        return;
    }
    next();
}
