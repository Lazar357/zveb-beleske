import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import jwt from 'jsonwebtoken';
import { config } from './config.ts';
import * as repo from './repo.ts';

export interface AccessClaims { userId: number, email: string }

