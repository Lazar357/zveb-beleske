import type { NextFunction, Request, Response } from "express";
import cors from "cors";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import { config } from "./config.ts";
import { messagePage } from "./views.ts";

export const securityHeaders = helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formActions: ["'self'"],
      frameAncestors: ["'none'"],
    },
  },
  xFrameOptions: { action: "deny" },
  referrerPolicy: { policy: "same-origin" },
  xContentTypeOptions: true,
  xPoweredBy: false,
});

export function originGuard(req: Request, res: Response, next: NextFunction) {
  const origin = req.get("origin");
  if (origin !== undefined && origin !== config.allowedOrigin) {
    res.status(403).json({ error: "Origin nije dozvoljen!" });
    return;
  }
  next();
}

export const corsPolicy = cors({
  origin: config.allowedOrigin,
  credentials: true,
  methods: ["GET", "POST", "PUT", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization", "X-CSRF-Token"],
  maxAge: 600,
});

export const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  skipSuccessfulRequests: true,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  handler: (req, res) => {
    const msg = "Previse neuspesnih pokusaja prijave. Pokusajte ponovo kasnije";
    if (req.originalUrl.startsWith("/api"))
      res.status(429).json({ error: msg });
    else
      res.status(429).type("html").send(messagePage("Previse pokusaja", msg));
  },
});
