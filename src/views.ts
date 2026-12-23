import type { FieldError } from "./validators.ts";
import type { NoteRow } from "./repo.ts";

// ENKODIRANJE IZLAZA: svaka vrednost umetnuta u HTML šablon prolazi kroz esc().
// Ugrađeni CSP je druga linija odbrane; enkodiranje sprečava da se umetnuti
// markup uopšte interpretira (npr. ubacivanje formi/linkova, pa i XSS u
// pretraživačima ili slučajevima kada se CSP zaobiđe ili pogrešno podesi).
    const MAP: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
    };
export const esc = (s: string) => s.replace(/[&<>"']/g, (c) => MAP[c] ?? c);

class Safe {
  value: string;
  constructor(value: string) {
    this.value = value;
  }
}

// Tagirani šablon: sve interpolirane vrednosti se enkodiraju, osim rezultata
// drugog html`` šablona (koji su već enkodirani).
function html(strings: TemplateStringsArray, ...values: unknown[]): Safe {
  const part = (v: unknown): string =>
    v instanceof Safe
      ? v.value
      : Array.isArray(v)
        ? v.map(part).join("")
        : esc(String(v ?? ""));
  return new Safe(
    strings.reduce(
      (out, s, i) => out + s + (i < values.length ? part(values[i]) : ""),
      "",
    ),
  );
}

interface Session {
  email: string;
  csrf: string;
}

function layout(title: string, body: Safe, session?: Session): string {
  const nav = session
    ? html`<nav>
        <span>${session.email}</span>
        <a href="/notes">Moje beleške</a>
        <form method="post" action="/auth/logout" class="inline">
          <button type="submit">Odjava</button>
        </form>
      </nav>`
    : html`<nav>
        <a href="/login">Prijava</a> <a href="/register">Registracija</a>
      </nav>`;
  return html`<!doctype html>
    <html lang="sr">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>${title}</title>
        <link rel="stylesheet" href="/static/style.css" />
      </head>
      <body>
        <header>
          <h1>Lične beleške</h1>
          ${nav}
        </header>
        <main>${body}</main>
      </body>
    </html>`.value;
}

const errorList = (errors: FieldError[]) =>
  errors.length
    ? html`<ul class="errors">
        ${errors.map(
          (e) => html`<li><strong>${e.field}</strong>: ${e.message}</li>`,
        )}
      </ul>`
    : html``;

export function messagePage(title: string, message: string, session?: Session) {
  return layout(
    title,
    html`<h2>${title}</h2>
      <p>${message}</p>`,
    session,
  );
}

export function loginPage(errors: FieldError[] = [], email = "") {
  return layout(
    "Prijava",
    html`<h2>Prijava</h2>
      ${errorList(errors)}
      <form method="post" action="/login">
        <label
          >E-pošta
          <input
            type="email"
            name="email"
            value="${email}"
            required
            autocomplete="username"
        /></label>
        <label
          >Lozinka
          <input
            type="password"
            name="password"
            required
            autocomplete="current-password"
        /></label>
        <button type="submit">Prijavi se</button>
      </form>`,
  );
}

export function registerPage(errors: FieldError[] = [], email = "") {
  return layout(
    "Registracija",
    html`<h2>Registracija</h2>
      ${errorList(errors)}
      <form method="post" action="/register">
        <label
          >E-pošta
          <input
            type="email"
            name="email"
            value="${email}"
            required
            autocomplete="username"
        /></label>
        <label
          >Lozinka (8-72 karaktera)
          <input
            type="password"
            name="password"
            required
            minlength="8"
            maxlength="72"
            autocomplete="new-password"
        /></label>
        <button type="submit">Registruj se</button>
      </form>`,
  );
}

export function notesPage(
  session: Session,
  notes: NoteRow[],
  errors: FieldError[] = [],
  values = { title: "", text: "" },
) {
  return layout(
    "Moje beleške",
    html`<h2>Nova beleška</h2>
      ${errorList(errors)}
      <form method="post" action="/notes">
        <input type="hidden" name="_csrf" value="${session.csrf}" />
        <label
          >Naslov (najviše 100)
          <input name="title" value="${values.title}" required maxlength="100"
        /></label>
        <label
          >Tekst (najviše 2000)
          <textarea name="text" required maxlength="2000" rows="5">
${values.text}</textarea
          >
        </label>
        <button type="submit">Sačuvaj</button>
      </form>
      <h2>Moje beleške</h2>
      ${notes.length
        ? html`<ul class="notes">
            ${notes.map(
              (n) =>
                html`<li>
                  <a href="/notes/${n.id}">${n.title}</a>
                  <small>${n.updated_at}</small>
                </li>`,
            )}
          </ul>`
        : html`<p>Još nemate beleški.</p>`}`,
    session,
  );
}

export function notePage(
  session: Session,
  note: NoteRow,
  errors: FieldError[] = [],
  values?: { title: string; text: string },
) {
  const v = values ?? { title: note.title, text: note.text };
  return layout(
    "Beleška",
    html`<h2>${note.title}</h2>
      <pre class="note-text">${note.text}</pre>
      <p>
        <small
          >Kreirana: ${note.created_at} · Izmenjena: ${note.updated_at}</small
        >
      </p>
      <h3>Izmena</h3>
      ${errorList(errors)}
      <form method="post" action="/notes/${note.id}/update">
        <input type="hidden" name="_csrf" value="${session.csrf}" />
        <label
          >Naslov
          <input name="title" value="${v.title}" required maxlength="100"
        /></label>
        <label
          >Tekst
          <textarea name="text" required maxlength="2000" rows="5">
${v.text}</textarea
          >
        </label>
        <button type="submit">Izmeni</button>
      </form>
      <form method="post" action="/notes/${note.id}/delete">
        <input type="hidden" name="_csrf" value="${session.csrf}" />
        <button type="submit" class="danger">Obriši belešku</button>
      </form>
      <p><a href="/notes">← Nazad na listu</a></p>`,
    session,
  );
}
