import express, { type Request, type Response } from "express";
import * as repo from "../repo.ts";
import {
  loginRules,
  noteRules,
  registerRules,
  validationFailure,
} from "../validators.ts";
import { matchedData } from "express-validator";
import { registerUser, verifyCredentials } from "../auth-service.ts";
import { loginLimiter } from "../security.ts";
import {
  apiAuth,
  authOf,
  csrfProtect,
  endSessionCookies,
  REFRESH_COOKIE,
  renewAccessCookie,
  startSession,
} from "../middleware/auth.ts";
import { config } from "../config.ts";
import { refreshSession, revokeRefresh } from "../tokens.ts";

export const api = express.Router();

const dto = (n: repo.NoteRow) => ({
  id: n.id,
  title: n.title,
  text: n.text,
  createdAt: n.created_at,
  updatedAt: n.updated_at,
});
const parseId = (req: Request): number | null => {
  const raw = String(req.params.id);
  return /^\d{1,15}$/.test(raw) ? Number(raw) : null;
};

api.post(
  "/auth/register",
  ...registerRules,
  async (req: Request, res: Response) => {
    const errors = validationFailure(req);

    if (errors) {
      res.status(400).json({ errors });
      return;
    }
    const { email, password } = matchedData(req) as {
      email: string;
      password: string;
    };
    const user = await registerUser(email, password);
    if (!user) {
      res.status(409).json({ error: "Nalog sa ovom e-postom vec postoji" });
      return;
    }
    res.status(201).json({
      id: user.id,
      email: user.email,
    });
  },
);

api.post(
  "/auth/login",
  loginLimiter,
  ...loginRules,
  async (req: Request, res: Response) => {
    const errors = validationFailure(req);

    if (errors) {
      res.status(400).json({ errors });
      return;
    }
    const { email, password } = matchedData(req) as {
      email: string;
      password: string;
    };
    const user = await verifyCredentials(email, password);
    if (!user) {
      res.status(401).json({
        error: "Neispavna e-posta ili lozinka",
      });
      return;
    }
    const accessToken = startSession(res, user);
    res.json({
      accessToken,
      expiresIn: config.accessTtlSec,
    });
  },
);

api.post("/auth/refresh", (req, res) => {
  const rt = req.cookies?.[REFRESH_COOKIE];
  const renewed = typeof rt === "string" ? refreshSession(rt) : null;
  if (!renewed) {
    endSessionCookies(res);
    res.status(401).json({
      error: "Sesija nije vazeca",
    });
    return;
  }
  renewAccessCookie(res, renewed.accessToken);
  res.json({
    accessToken: renewed.accessToken,
    expiresIn: config.accessTtlSec,
  });
});

api.post("/auth/logout", (req, res) => {
  const rt = req.cookies?.[REFRESH_COOKIE];
  if (typeof rt === "string") revokeRefresh(rt);
  endSessionCookies(res);
  res.status(204).end();
});

api.use("/notes", apiAuth, csrfProtect);

api.get("notes", (_req, res) => {
  res.json({
    notes: repo.listNotes(authOf(res).userId).map(dto),
  });
});

api.post("/notes", ...noteRules, (req, res) => {
  const errors = validationFailure(req);
  if (errors) {
    res.status(400).json({
      errors,
    });
    return;
  }
  const { title, text } = matchedData(req) as { title: string; text: string };
  const { userId } = authOf(res);
  const id = repo.createNote(userId, title, text);
  res.status(201).json(dto(repo.findOwnedNote(id, userId)!));
});

api.get("/notes/:id", (req, res) => {
  const id = parseId(req);
  const note =
    id === null ? undefined : repo.findOwnedNote(id, authOf(res).userId);
  if (!note) {
    res.status(404).json({
      error: "Beleska nije pronadjena!",
    });
    return;
  }
  res.json(dto(note));
});

api.put("/notes/:id", ...noteRules, (req, res) => {
  const id = parseId(req);
  const { userId } = authOf(res);
  const note =
    id === null ? undefined : repo.findOwnedNote(id, authOf(res).userId);
  if (!note) {
    res.status(404).json({
      error: "Beleska nije pronadjena!",
    });
    return;
  }
  const errors = validationFailure(req);
  if (errors) {
    res.status(400).json({ errors });
    return;
  }
  const { title, text } = matchedData(req) as { title: string; text: string };
  repo.updateOwnedNote(note.id, userId, title, text);
  res.json(dto(repo.findOwnedNote(note.id, userId)!));
});

api.delete('/notes/:id', (req,res) => {
    const id = parseId(req);
    if ( id === null || !repo.deleteOwnedNote(id, authOf(res).userId)) {
        res.status(404).json({
            error: 'Beleska nije pronadjena'
        })
        return;
    }
    res.status(204).end();
})
