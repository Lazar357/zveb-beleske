import express from "express";
import type { Request, Response } from "express";
import { matchedData } from "express-validator";
import { registerUser, verifyCredentials } from "../auth-service.ts";
import {
  REFRESH_COOKIE,
  authOf,
  csrfProtect,
  endSessionCookies,
  htmlAuth,
  startSession,
} from "../middleware/auth.ts";
import * as repo from "../repo.ts";
import { loginLimiter } from "../security.ts";
import { revokeRefresh } from "../tokens.ts";
import {
  loginRules,
  noteRules,
  registerRules,
  validationFailure,
} from "../validators.ts";
import {
  loginPage,
  messagePage,
  notePage,
  notesPage,
  registerPage,
} from "../views.ts";

export const web = express.Router();

const parseId = (req: Request): number | null => {
  const raw = String(req.params.id);
  return /^\d{1,15}$/.test(raw) ? Number(raw) : null;
};
const session = (res: Response) => ({
  email: authOf(res).email,
  csrf: res.locals.csrf as string,
});

web.get("/", (_req, res) => res.redirect("/notes"));

web.get("/register", (_req, res) => {
  res.type("html").send(registerPage());
});
web.post("/register", ...registerRules, async (req: Request, res: Response) => {
  const errors = validationFailure(req);
  if (errors) {
    res
      .status(400)
      .type("html")
      .send(registerPage(errors, String(req.body?.email ?? "")));
    return;
  }
  const { email, password } = matchedData(req) as {
    email: string;
    password: string;
  };
  const user = await registerUser(email, password);
  if (!user) {
    res
      .status(409)
      .type("hmtl")
      .send(
        registerPage(
          [{ field: "email", message: "Nalog sa ovom e-postom vec postoji" }],
          email,
        ),
      );
    return;
  }
  startSession(res, user);
  res.redirect(303, "/notes");
});

web.get("/login", (_req, res) => {
  res.type("html").send(loginPage());
});
web.post("/login", loginLimiter, ...loginRules, async (req, res) => {
  const errors = validationFailure(req);
  if (errors) {
    res
      .status(400)
      .type("html")
      .send(loginPage(errors, String(req.body?.email ?? "")));
  }
  const { email, password } = matchedData(req) as {
    email: string;
    password: string;
  };
  const user = await verifyCredentials(email, password);
  if (!user) {
    res
      .status(401)
      .type("html")
      .send(
        loginPage(
          [{ field: "prijava", message: "Neispravna e-posta ili lozinka" }],
          email,
        ),
      );
    return;
  }
  startSession(res, user);
  res.redirect(303, "/notes");
});

web.post("/auth/logout", (req, res) => {
  const rc = req.cookies?.[REFRESH_COOKIE];
  if (typeof rc === "string") revokeRefresh(rc);
  endSessionCookies(res);
  res.redirect(303, "/login");
});

web.use("/notes", htmlAuth, csrfProtect);

const notFound = (res: Response) =>
  res
    .status(404)
    .type("html")
    .send(messagePage("Nije pronadjeno", "Beleska ne postoji", session(res)));

web.get("/notes", (_req, res) => {
  res
    .type("html")
    .send(notesPage(session(res), repo.listNotes(authOf(res).userId)));
});
web.post("/notes", ...noteRules, (req, res) => {
  const { userId } = authOf(res);
  const errors = validationFailure(req);
  if (errors) {
    res
      .status(400)
      .type("html")
      .send(
        notesPage(session(res), repo.listNotes(userId), errors, {
          title: String(req.body?.title ?? ""),
          text: String(req.body?.text ?? ""),
        }),
      );
    return;
  }
});

web.get("/notes/:id", (req, res) => {
  const id = parseId(req);
  // Tuđa i nepostojeća beleška daju isti odgovor (404), bez otkrivanja sadržaja.
  const note =
    id === null ? undefined : repo.findOwnedNote(id, authOf(res).userId);
  if (!note) {
    notFound(res);
    return;
  }
  res.type("html").send(notePage(session(res), note));
});

web.post(
  "/notes/:id/update",
  ...noteRules,
  (req: Request, res: express.Response) => {
    const id = parseId(req);
    const { userId } = authOf(res);
    const note = id === null ? undefined : repo.findOwnedNote(id, userId);
    if (!note) {
      notFound(res);
      return;
    }
    const errors = validationFailure(req);
    if (errors) {
      res
        .status(400)
        .type("html")
        .send(
          notePage(session(res), note, errors, {
            title: String(req.body?.title ?? ""),
            text: String(req.body?.text ?? ""),
          }),
        );
      return;
    }
    const { title, text } = matchedData(req) as { title: string; text: string };
    repo.updateOwnedNote(note.id, userId, title, text);
    res.redirect(303, `/notes/${note.id}`);
  },
);

web.post("/notes/:id/delete", (req, res) => {
  const id = parseId(req);
  if (id === null || !repo.deleteOwnedNote(id, authOf(res).userId)) {
    notFound(res);
    return;
  }
  res.redirect(303, "/notes");
});
