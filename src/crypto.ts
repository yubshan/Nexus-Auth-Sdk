export function getCrypto(): Crypto{
    if(typeof crypto !== "undefined") return crypto;
    if(typeof window !== "undefined") return window.crypto;
    throw new Error ('Nexus Auth SDK: No secure cryptographic runtime enviroment found.');
};


export function generateRandomString(bytes = 43) : string{
    const charset= 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz123456789-._~';
    const uint32Array = new Uint32Array(bytes);
    
    getCrypto().getRandomValues(uint32Array);

    let result ="";
    for(let i = 0 ; i < bytes; i++){
        result += charset[uint32Array[i] % charset.length];
    }
    return result;
}


export async function generateCodeChallenge(verifier: string): Promise<string>{
    const encoder = new TextEncoder();
    const data = encoder.encode(verifier);
    const hashBuffer = await getCrypto().subtle.digest('SHA-256', data);
    const bytes = new Uint8Array(hashBuffer);
    
    const binary = String.fromCharCode(...bytes);
    return btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

export function encodeToBase64(rawData: string): string{
    const encoder = new TextEncoder();
    const data = encoder.encode(rawData);
    let binary = '';
    for(let i = 0 ; i < data.byteLength; i++){
        binary += String.fromCharCode(data[i]);
    }
    return btoa(binary);
}

export function decodeFromBase64Url(encodedBase64Url: string): string{
    let base64 = encodedBase64Url.replace(/-/g, '+').replace(/_/g, "/");

    while(base64.length % 4){
        base64 += "=";
    }

    return atob(base64);

}

export function base64UrlToUint8Array(base64UrlString: string): Uint8Array {
    const rawBinaryString = decodeFromBase64Url(base64UrlString);
    const len = rawBinaryString.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        bytes[i] = rawBinaryString.charCodeAt(i);
    }
    return bytes;
}


export async function verifyRSA(publicKey: CryptoKey, signedSignature: string, combinedSignedToken: string): Promise<boolean> {
    const encoder = new TextEncoder();
    const dataBuffer = encoder.encode(combinedSignedToken); 
    
    
    const signatureBuffer = base64UrlToUint8Array(signedSignature);
    const safeBufferSource = new Uint8Array(signatureBuffer).buffer;

    return await getCrypto().subtle.verify(
        {
            name: "RSASSA-PKCS1-v1_5",
            hash: { name: "SHA-256" },
        }, 
        publicKey, 
        safeBufferSource, 
        dataBuffer
    );
}


export async function importCryptoKey(key: JsonWebKey): Promise<CryptoKey>{
    return getCrypto().subtle.importKey(
        "jwk", 
        key, 
        {
            name: "RSASSA-PKCS1-v1_5",
            hash: { name: "SHA-256" },
        },
        true, 
        ['verify']
    )
}