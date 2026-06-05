import { decodeFromBase64Url, encodeToBase64, generateCodeChallenge, generateRandomString, importCryptoKey } from "./crypto";
import { JwtPayload, validateJWK } from "./jwt";

export interface ISessionStorage {
    getItem(key: string): string | null;
    setItem(key: string, value: string): void;
    removeItem(key: string): void; 
}

export interface NexusClientConfig {
    clientId: string;
    clientSecret: string | null;
    casBaseUrl: string;
    redirectUri: string;
    tokenEndpointAuthMethod: 'post' | 'secret';
    clientType: 'public' | 'confidential';
    scopes: ('openid' | 'profile' | 'email')[];
    storageSession?: ISessionStorage; 
    jwksUri: string | null;
}

export interface TokenFlowResult {
    access_token: string;
    token_type: string;
    expires_in: number;
    refresh_token: string | null;
    id_token: string | null;
    scopes: ('openid' | 'profile' | 'email')[];
}

export interface AuthorizationFlowResult {
    url: string;
    state: string;
    nonce: string | null; 
    codeVerifier: string | null;
}

export class NexusAuthClient {
    private config: NexusClientConfig;
    private accessToken: string | null = null;
    private refreshToken: string | null = null;
    private idToken: string | null = null;
    private tokenExpiresAt: number | null = null;
    private codeVerifier: string | null = null;
    private jwkCache: Map<string, CryptoKey> = new Map();
    constructor(config: NexusClientConfig) {
        this.config = config;
        this.loadSessionData();
    }

    private getStorage(): ISessionStorage | null {
        if (this.config.storageSession) {
            return this.config.storageSession;
        }
        if (typeof window !== 'undefined' && typeof window.sessionStorage !== 'undefined') {
            return window.sessionStorage;
        }
        return null;
    }

    private loadSessionData(): void {
        const storage = this.getStorage();
        if (storage) {
            this.accessToken = storage.getItem('nexus_access_token');
            this.refreshToken = storage.getItem('nexus_refresh_token');
            this.idToken = storage.getItem('nexus_id_token');
            const expires = storage.getItem('nexus_token_expires_at');
            this.tokenExpiresAt = expires ? parseInt(expires) : null;
        }
    }
    private async handleJWKS(kid: string): Promise<CryptoKey | undefined>{
        if(this.jwkCache.has(kid)){
            return this.jwkCache.get(kid);
        };
        const jwksUrl =  this.config.jwksUri ||  `${this.config.casBaseUrl}/oauth/.well-known/jwks.json`;
        const response = await fetch(jwksUrl);

        if(!response.ok){
            throw new Error (`Nexus Auth SDK: Failed to fetch from ${jwksUrl}`);
        }

        const {keys} = await response.json() as {keys: any[]}
        const matchingKey = keys.find((key) => key.kid === kid);
        if(!matchingKey){
            throw new Error(`Nexus Auth SDK: Unable to find the public key matching the kid: ${kid}`);
        }

        const importedKey = await  importCryptoKey(matchingKey);

        this.jwkCache.set(kid, importedKey);

        return importedKey;
    }
    public getAuthorizeUrl(
        state: string, 
        nonce?: string | null, 
        codeChallenge?: string | null, 
        codeChallengeMethod?: string | null
    ): string {
        const scopeString = this.config.scopes.join(' ');
        const urlParams = new URLSearchParams({
            state: state,
            client_id: this.config.clientId, 
            redirect_uri: this.config.redirectUri, 
            scope: scopeString, 
            response_type: 'code',
        });
        if (nonce) {
            urlParams.append('nonce', nonce);
        }
        if (codeChallenge) {
            urlParams.append('code_challenge', codeChallenge);
            urlParams.append('code_challenge_method', codeChallengeMethod || 'S256');
        }
        return `${this.config.casBaseUrl}/oauth/authorize?${urlParams.toString()}`;
    }  

    public async handleAuthorizeCall(): Promise<AuthorizationFlowResult> {
        const state: string = generateRandomString();
        let nonce: string | null = null;
        let codeChallenge: string | null = null;
        let codeChallengeMethod: string | null = null;
        
        if (this.config.scopes.includes('openid')) {
            nonce = generateRandomString();
        }

        if (this.config.clientType === "public") {
            this.codeVerifier = generateRandomString();
            codeChallenge = await generateCodeChallenge(this.codeVerifier);
            codeChallengeMethod = 'S256';
        }

        const authorizeUrl = this.getAuthorizeUrl(state, nonce, codeChallenge, codeChallengeMethod); 

        const storage = this.getStorage();
        
        if (storage) {
            storage.setItem('nexus_auth_state', state);
            if (nonce) storage.setItem('nexus_auth_nonce', nonce);
            if (this.codeVerifier) storage.setItem('nexus_auth_verifier', this.codeVerifier);
        }

        if (typeof window !== 'undefined' && typeof window.location !== 'undefined') {
            window.location.href = authorizeUrl;
        }

        return {
            url: authorizeUrl, 
            state: state, 
            nonce: nonce, 
            codeVerifier: this.codeVerifier
        };
    } 



    public getBasicHeader(): string {
        if (!this.config.clientSecret) {
            throw new Error('Nexus Auth SDK: Missing client secret required for Basic Authentication header.');
        }
        const rawBasic = `${this.config.clientId}:${this.config.clientSecret}`;
        return encodeToBase64(rawBasic);
    }

    public async callTokenEndpoint(
        grantType: string, 
        incomingScopes: string[] | null, 
        code?: string | null, 
        refreshToken?: string | null, 
        passedCodeVerifier?: string | null
    ): Promise<TokenFlowResult> {
        const tokenUrl = `${this.config.casBaseUrl}/oauth/token`;

        const rawBody: Record<string, string> = {
            grant_type: grantType, 
            client_id: this.config.clientId
        };

        if (code) rawBody.code = code;
        if (code && this.config.redirectUri) rawBody.redirect_uri = this.config.redirectUri;
        if (refreshToken) rawBody.refresh_token = refreshToken;
        if (incomingScopes && incomingScopes.length > 0) rawBody.scope = incomingScopes.join(' ');

        const activeVerifier = passedCodeVerifier || this.codeVerifier;
        if (activeVerifier) rawBody.code_verifier = activeVerifier;
        
        const headers: Record<string, string> = {
            'Content-Type': 'application/x-www-form-urlencoded'
        };

        if (this.config.clientType === 'confidential') {
            if (this.config.tokenEndpointAuthMethod === 'secret') {
                headers['Authorization'] = `Basic ${this.getBasicHeader()}`;  
            } else if (this.config.tokenEndpointAuthMethod === 'post' && this.config.clientSecret) {
                rawBody.client_secret = this.config.clientSecret;
            } else {
                throw new Error('Nexus Auth SDK: invalid token endpoint authorization method, valid are ["secret","post"]');
            }
        }

        const formData: string = new URLSearchParams(rawBody).toString();

        const response = await fetch(tokenUrl, {
            method: 'POST', 
            headers: headers, 
            body: formData
        });

        if (!response.ok) {
            const errorDetails = await response.text().catch(() => 'No response body');
            throw new Error(`Nexus Auth SDK: Server error (${response.status}) - ${errorDetails}`);
        }
        
        return await response.json();
    } 

    public async handleCodeTokenCall(code: string, passedCodeVerifier: string | null): Promise<TokenFlowResult> {
        let finalVerifier = passedCodeVerifier;

        if (!finalVerifier) {
            const storage = this.getStorage();
            if (storage) {
                finalVerifier = storage.getItem('nexus_auth_verifier');
            }
        }

        return await this.callTokenEndpoint(
            'authorization_code', 
            null, 
            code,
            null,
            finalVerifier
        );
    }

    public async handleRefreshTokenCall(refreshToken: string): Promise<TokenFlowResult> {
        return await this.callTokenEndpoint(
            'refresh_token', 
            null, 
            null, 
            refreshToken
        );
    }

    public async handleClientTokenCall(incomingScopes: string[]): Promise<TokenFlowResult> {
        return await this.callTokenEndpoint(
            'client_credentials', 
            incomingScopes, 
            null, 
            null
        );
    }

    public storeSessionData(tokenData: TokenFlowResult): void {
        this.accessToken = tokenData.access_token;
        this.refreshToken = tokenData.refresh_token;
        this.idToken = tokenData.id_token;
        this.tokenExpiresAt = tokenData.expires_in;

        const storage = this.getStorage();
        if (storage) {
            storage.setItem('nexus_access_token', this.accessToken);
            if (this.refreshToken) storage.setItem('nexus_refresh_token', this.refreshToken);
            if (this.idToken) storage.setItem('nexus_id_token', this.idToken);
            storage.setItem('nexus_token_expires_at', this.tokenExpiresAt.toString());
        }
    }

    public async handleCallback(currentUrl: string): Promise<TokenFlowResult> {

        const urlObj = new URL(currentUrl);
        const code = urlObj.searchParams.get('code');
        const incomingState = urlObj.searchParams.get('state');
        const error = urlObj.searchParams.get('error');

        if (error) {
            throw new Error(`Nexus Auth SDK: Authorization server returned with error: ${error}`);
        }
        
        if (!code || !incomingState) {
            throw new Error('Nexus Auth SDK: Missing structural authorization parameters in callback URL.');
        }
        
        const storage = this.getStorage();
          const savedState = storage ? storage.getItem('nexus_auth_state') : null;
        const finalVerifier = storage ? storage.getItem('nexus_auth_verifier') : null;
        
        if (storage) {
            storage.removeItem('nexus_auth_state');
            storage.removeItem('nexus_auth_verifier');
        }

        if (!savedState || savedState !== incomingState) {
            throw new Error('Nexus Auth SDK: Security Violation. State mismatch detected.');
        }

        const tokenData = await this.handleCodeTokenCall(code, finalVerifier);

        this.storeSessionData(tokenData);
        return tokenData;
    }


    public async handleOIDC(idToken: string, nonce?: string | null): Promise<JwtPayload | null> {
        const parts = idToken.split('.');
        if(parts.length !== 3) throw new Error(`Nexus Auth SDK: Malformed ID Token formatting structure.`);

        const header = JSON.parse(decodeFromBase64Url(parts[0]));
        if(!header.kid){
            throw new Error('Nexus Auth SDK: Missing cryptographic "kid" parameter claim in token header header.');
        }

        const publicKey : CryptoKey  | undefined= await this.handleJWKS(header.kid);
        if(!publicKey) throw new Error(`Nexus Auth SDK: Unable to find the public key matching the kid: ${header.kid}`);
        const payload: JwtPayload | null = await validateJWK(publicKey, idToken);
        if (!payload) {
            throw new Error('Nexus Auth SDK: Invalid idToken or public key.');
        }

        if (payload.iss !== this.config.casBaseUrl) {
            throw new Error('Nexus Auth SDK: Unable to recognize the issuer of the token.');
        }

        if (payload.aud !== this.config.clientId) {
            throw new Error('Nexus Auth SDK: The id_token does not belong to this client.');
        }

        let savedNonce: string | null = null;
        const storage = this.getStorage();

        if (storage) {
            savedNonce = storage.getItem('nexus_auth_nonce');
            storage.removeItem('nexus_auth_nonce');
        } else if (nonce) {
            savedNonce = nonce;
        }

        if (payload.nonce || savedNonce) {
            if (!savedNonce || savedNonce !== payload.nonce) {
                throw new Error('Nexus Auth SDK: Security Violation. Nonce mismatch detected.');
            }
        }

        return payload;
    }
   
    public async getValidToken(): Promise<string | null> {
        const storage = this.getStorage();
        let currentToken = storage ? storage.getItem('nexus_access_token') : this.accessToken;
        let currentRefreshToken = storage ? storage.getItem('nexus_refresh_token') : this.refreshToken;
        let expiresAtStr = storage ? storage.getItem('nexus_token_expires_at') : this.tokenExpiresAt?.toString();
        let currentExpiresAt = expiresAtStr ? parseInt(expiresAtStr) : null;
        if (!currentToken) return null;

        const currentTime = Math.floor(Date.now() / 1000);
        const expiresSoon = currentExpiresAt ? currentTime >= currentExpiresAt - 30 : false;

        if (expiresSoon && currentRefreshToken) {
            try {
                console.log('Nexus Auth SDK: Automatic token rotation triggered.');
                const newTokenData = await this.handleRefreshTokenCall(currentRefreshToken);
                this.storeSessionData(newTokenData);
                return newTokenData.access_token;
            } catch (error) {
                console.error('Nexus Auth SDK: Automatic token rotation failed.', error);
                this.logoutLocal();
                return null;
            }
        }
        return currentToken;
    }

    public isAuthenticated(): boolean {
        if (!this.accessToken) return false;
        if (!this.tokenExpiresAt) return true;
        const currentTime = Math.floor(Date.now() / 1000);
        
        return currentTime < this.tokenExpiresAt;
    }

    public logoutLocal(): void {
        this.accessToken = null;
        this.refreshToken = null;
        this.idToken = null;
        this.tokenExpiresAt = null;

        const storage = this.getStorage();
        if (storage) {
            storage.removeItem('nexus_access_token');
            storage.removeItem('nexus_refresh_token');
            storage.removeItem('nexus_id_token');
            storage.removeItem('nexus_token_expires_at');
        }
    }


    public logout(postLogoutRedirectUri?: string): void {
        this.logoutLocal();

        if (typeof window !== 'undefined') {
            const logoutUrl = new URL(`${this.config.casBaseUrl}/auth/logout`);
            logoutUrl.searchParams.append('client_id', this.config.clientId);
            if (postLogoutRedirectUri) {
                logoutUrl.searchParams.append('post_logout_redirect_uri', postLogoutRedirectUri);
            }
            window.location.href = logoutUrl.toString();
        }
    }
}


