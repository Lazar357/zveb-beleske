import { body, validationResult } from "express-validator";
import type { Request } from "express";

export interface FieldError { field:string, message: string }

const email = () => 
    body('email').isString().withMessage('E-posta je obavezna').bail()
    .trim().toLowerCase()
    .isEmail().withMessage('Neispravan Format e-poste').bail()
    .isLength({ max: 254 }).withMessage('E-posta je predugacka');

export const registerRules = [
    email(),
    body('password').isString().withMessage('Lozinka je obavezna').bail()
    .isLength({ min: 8, max: 72}).withMessage('Lozinka mora imati izmedju 8 i 72 karaktera')
];

export const loginRules = [
    email(),
    body('password').isString().withMessage('Lozinka je obavezna').bail()
    .isLength({ min: 1, max: 72 }).withMessage('Neispravna lozinka')
];

export const noteRules = [
    body('title').isString().withMessage('Naslov je obavezan').bail()
        .trim().isLength({ min: 1, max: 100 }).withMessage('Naslov mora imati od 1 do 100 karaktera'),
    body('text').isString().withMessage('Tekst je obavezan').bail()
        .trim().isLength({ min: 1, max: 2000 }).withMessage('Tekst mora imati od 1 do 2000 karaktera')
];

export function validationFailure(req: Request): FieldError[] | null {
    const result = validationResult(req);
    if(result.isEmpty()) return null;
    return result.array({ onlyFirstError: true }).map((e) => ({
        field: e.type === 'field' ? e.path : 'zahtev',
        message: String(e.msg)
    }));
}