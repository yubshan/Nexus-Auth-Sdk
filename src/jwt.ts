import {  decodeFromBase64Url, verifyRSA } from "./crypto";

export interface JwtPayload {
    iss: string; 
    sub: string; 
    aud: string; 
    exp: number; 
    iat: number;
    nonce?: string | null;
    name: string | null;
    preferred_username: string | null;
    family_name: string | null;
    picture: string | null;
    updated_at: number | null;
    email: string | null;
    email_verified: boolean;
}

 
export async function validateJWK(publicKey:CryptoKey ,recievedToken: string): Promise<JwtPayload | null>{
    const parts = recievedToken.split('.');
    if(parts.length !== 3) return null;
    try {
        const header  = JSON.parse(decodeFromBase64Url(parts[0]));
        const payload : JwtPayload = JSON.parse(decodeFromBase64Url(parts[1]));
        const signature = parts[2];
        
        if(header.alg !== 'RS256' || header.typ !== 'JWT'){
            return null;
        }

        const currentTime = Math.floor(Date.now() / 1000);
        if(currentTime >= payload.exp){
            return null;
        }

        const unsignedPart = `${parts[0]}.${parts[1]}`;
        const isValid = await  verifyRSA(publicKey, signature, unsignedPart);
        if(isValid){
            return payload;
        }
        return null;
    } catch (error) {
        return null;
    }

}