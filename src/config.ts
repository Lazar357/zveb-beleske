import { existsSync } from "node:fs";

if (existsSync('.env')) process.loadEnvFile('.env')

function required(name: string): string {
    const value = process.env[name]
    if(!value) throw new Error(`Nedostaje promenljiva ${name} u .env fajlu`);
    return value;
}

const jwtSecret = required('JWT_SECRET');
if (jwtSecret.length < 32) throw new Error('JWT_SECRET mora biti duzine najmanje 32 karaktera');

export const config = {
    port: Number(process.env.PORT),
    host: process.env.HOST ?? '',
    allowedOrigin: required('ALLOWED_ORIGIN'),
    jwtSecret,
    accessTtlSec: 15 * 60,
    refreshTtlSec: 7 * 24 * 60 * 60,
    bcryptcost: 12
}