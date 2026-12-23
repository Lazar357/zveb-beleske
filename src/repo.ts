import { db } from "./db.js";

export interface UserRow {
  id: number;
  email: string;
  password_hash: string;
}
export interface NoteRow {
  id: number;
  user_id: number;
  title: string;
  text: string;
  created_at: string;
  updated_at: string;
}

const q = {
  insertUser: db.prepare(
    "INSERT INTO users (email,password_hash) VALUES (?,?)",
  ),
  userByEmail: db.prepare(
    "SELECT id, email, password_hash FROM users WHERE email = ?",
  ),
  userById: db.prepare("SELECT id,email,password_hash FROM users WHERE id = ?"),

  insertRefresh: db.prepare(
    "INSERT INTO refresh_tokens (token_hash,user_id,expires_at) VALUES (?,?,?)",
  ),
  validRefresh: db.prepare(
    "SELECT user_id FROM refresh_tokens WHERE token_hash = ? AND revoked = 0 AND expires_at > ?",
  ),
  revokeRefresh: db.prepare(
    "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?",
  ),
  deleteRefresh: db.prepare(
    "DELETE FROM refresh_tokens WHERE expires_at < ? OR revoked = 1",
  ),

  insertNote: db.prepare(
    "INSERT INTO notes (user_id,title,text) VALUES (?,?,?)",
  ),
  notesByUser: db.prepare(
    "SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC, id DESC",
  ),
  ownedNote: db.prepare("SELECT * FROM notes WHERE id = ? AND user_id = ?"),
  updateNote: db.prepare(
    "UPDATE notes SET title = ?, text = ?, updated_at = datetime('now')",
  ),
  deleteNote: db.prepare("DELETE FROM notes WHERE id = ? AND user_id = ?"),
};

export function findUserByEmail(email: string): UserRow | undefined {
  return q.userByEmail.get(email) as unknown as UserRow | undefined;
}

export function findUserById(id: number): UserRow | undefined {
  return q.userById.get(id) as unknown as UserRow | undefined;
}

export function createUser(email: string, passwordHash: string): number | null {
  try {
    return Number(q.insertUser.run(email, passwordHash).lastInsertRowid);
  } catch {
    return null;
  }
}

export function storeRefreshToken(
  tokenHash: string,
  userId: number,
  expiresAt: number,
) {
  q.insertRefresh.run(tokenHash, userId, expiresAt);
}

export function findValidRefreshToken(tokenHash: string) {
  const row = q.validRefresh.get(
    tokenHash,
    Math.floor(Date.now() / 1000),
  ) as unknown as { user_id: number } | undefined;
  return row ? row.user_id : null;
}

export function revokeRefreshToken(tokenHash: string) {
  q.revokeRefresh.run(tokenHash);
}
export function deleteOldRefreshTokens() {
  q.deleteRefresh.run(Math.floor(Date.now() / 1000));
}

export function listNotes(userId: number): NoteRow[] {
  return q.notesByUser.all(userId) as unknown as NoteRow[];
}

export function createNote(userId: number, title: string, text: string) {
  return Number(q.insertNote.run(userId, title, text).lastInsertRowid);
}

export function findOwnedNote(id: number, userId: number) {
  return q.ownedNote.get(id, userId) as unknown as NoteRow | undefined;
}

export function updateOwnedNote(
  id: number,
  userId: number,
  title: string,
  text: string,
): boolean {
  return Number(q.updateNote.run(title, text, id, userId).changes) > 0;
}

export function deleteOwnedNote(id: number, userId: number): boolean {
  return Number(q.deleteNote.run(id, userId).changes) > 0;
}
