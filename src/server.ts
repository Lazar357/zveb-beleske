import express, {
  type NextFunction,
  type Request,
  type Response,
} from "express";
import { corsPolicy, originGuard, securityHeaders } from "./security.ts";
import cookieParser from "cookie-parser";
import { api } from "./routes/api.ts";
import { web } from "./routes/web.ts";
import { messagePage } from "./views.ts";
import { deleteOldRefreshTokens } from "./repo.ts";
import { config } from "./config.ts";

const app = express();
app.disable("x-powered-by");

app.use(securityHeaders);
app.use(originGuard);
app.use(corsPolicy);
app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: false}));
app.use("/static", express.static("public", { index: false }));

app.use("/api", api);
app.use(web);

app.use((req, res) => {
  if (req.originalUrl.startsWith("/api")) {
    res.status(404).json({
      error: "Stranica ne postoji",
    });
  } else {
    res
      .status(404)
      .type("html")
      .send(messagePage("Nije pronadjeno", "Trazena stranica ne postoji"));
  }
});

app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
  const status =
    typeof err === "object" &&
    err !== null &&
    "status" in err &&
    err.status === 400
      ? 400
      : 500;
  console.error(
    "Greska u obradi zahteva: ",
    err instanceof Error ? err.name : "nepoznata",
  );
  const msg = status === 400 ? "Neispravan zahtev" : "Greska servera";
  if (req.originalUrl.startsWith("/api")) {
    res.status(status).json({
      error: msg,
    });
  } else {
    res.status(status).type("html").send(messagePage("Greska", msg));
  }
});
deleteOldRefreshTokens();
app.listen(config.port, config.host, () => {
  console.log(`Server radi na http://${config.host}:${config.port}`);
});
