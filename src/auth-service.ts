import bcrypt from "bcryptjs";
import { config } from "./config.ts";
import * as repo from "./repo.ts";

const DUMMY_HASH = bcrypt.hashSync("lazna-lozinka", config.bcryptcost);

export async function registerUser(
  email: string,
  password: string,
): Promise<{ id: number; email: string } | null> {
  const hash = await bcrypt.hash(password, config.bcryptcost);
  const id = repo.createUser(email, hash);
  return id === null ? null : { id, email };
}

export async function verifyCredentials(
  email: string,
  password: string,
): Promise<{ id: number; email: string } | null> {
  const user = repo.findUserByEmail(email);
  const ok = await bcrypt.compare(
    password,
    user ? user.password_hash : DUMMY_HASH,
  );
  return user && ok ? { id: user.id, email: user.email } : null;
}
