// ========================================
// Browser Storage Module
// ========================================
// This module handles all browser storage operations including:
// - Persistent storage (localStorage) with optional AES-GCM encryption
// - Session storage (sessionStorage) for temporary keypair persistence
// - Keypair encryption/decryption with password protection

// Note: This file depends on utilities from crypto.js:
// - arrayBufferToBase64()
// - base64ToArrayBuffer()

// ========================================
// Password-Based Encryption (PBKDF2 + AES-GCM)
// ========================================
async function deriveKeyFromPassword(password, salt) {
    const encoder = new TextEncoder();
    const passwordKey = await crypto.subtle.importKey(
        'raw',
        encoder.encode(password),
        'PBKDF2',
        false,
        ['deriveBits', 'deriveKey']
    );
    
    return await crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt: salt,
            iterations: 100000,
            hash: 'SHA-256'
        },
        passwordKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

async function encryptData(data, password) {
    const encoder = new TextEncoder();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKeyFromPassword(password, salt);
    
    const encrypted = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        encoder.encode(JSON.stringify(data))
    );
    
    return {
        encrypted: arrayBufferToBase64(encrypted),
        salt: arrayBufferToBase64(salt),
        iv: arrayBufferToBase64(iv)
    };
}

async function decryptData(encryptedData, password) {
    const decoder = new TextDecoder();
    const salt = base64ToArrayBuffer(encryptedData.salt);
    const iv = base64ToArrayBuffer(encryptedData.iv);
    const key = await deriveKeyFromPassword(password, new Uint8Array(salt));
    
    try {
        const decrypted = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: new Uint8Array(iv) },
            key,
            base64ToArrayBuffer(encryptedData.encrypted)
        );
        return JSON.parse(decoder.decode(decrypted));
    } catch (e) {
        throw new Error('Incorrect password or corrupted data');
    }
}

// ========================================
// Helper Functions
// ========================================
async function exportKeypairToJSON(kp) {
    const publicKeyJWK = await crypto.subtle.exportKey('jwk', kp.publicKey);
    const privateKeyJWK = await crypto.subtle.exportKey('jwk', kp.privateKey);
    
    return {
        id: kp.id,
        curve: kp.curve,
        publicKeyRaw: arrayBufferToBase64(kp.publicKeyRaw),
        publicKeyJWK: publicKeyJWK,
        privateKeyJWK: privateKeyJWK,
        timestamp: kp.timestamp
    };
}

async function importKeypairFromJWK(keyData) {
    const publicKey = await crypto.subtle.importKey(
        'jwk',
        keyData.publicKeyJWK,
        { name: 'ECDH', namedCurve: keyData.curve },
        true,
        []
    );
    
    const privateKey = await crypto.subtle.importKey(
        'jwk',
        keyData.privateKeyJWK,
        { name: 'ECDH', namedCurve: keyData.curve },
        true,
        ['deriveBits']
    );
    
    return {
        id: keyData.id,
        curve: keyData.curve,
        publicKey: publicKey,
        privateKey: privateKey,
        publicKeyRaw: base64ToArrayBuffer(keyData.publicKeyRaw),
        timestamp: keyData.timestamp
    };
}

// ========================================
// Session Storage (sessionStorage)
// ========================================
async function saveKeypairsToSession() {
    // Export keys as JWK for storage
    const sessionData = [];
    for (const kp of state.keypairs) {
        sessionData.push(await exportKeypairToJSON(kp));
    }
    sessionStorage.setItem('dhkex_keypairs', JSON.stringify(sessionData));
    sessionStorage.setItem('dhkex_active', state.activeKeypairId);
}

async function restoreKeypairsFromSession() {
    try {
        const savedKeypairs = sessionStorage.getItem('dhkex_keypairs');
        const savedActive = sessionStorage.getItem('dhkex_active');
        
        if (savedKeypairs) {
            const sessionData = JSON.parse(savedKeypairs);
            
            for (const data of sessionData) {
                // Import keys from JWK
                const keypairData = await importKeypairFromJWK(data);
                state.keypairs.push(keypairData);
            }
            
            if (savedActive) {
                state.activeKeypairId = savedActive;
            }
            
            updateKeypairList();
            if (state.activeKeypairId) {
                updateShareSection();
            }
            
            console.log('Restored ' + state.keypairs.length + ' keypair(s) from session');
        }
    } catch (e) {
        console.error('Failed to restore session:', e);
    }
}

// ========================================
// Persistent Storage (localStorage)
// ========================================
async function loadPersistentKeypairs() {
    try {
        const savedKeys = JSON.parse(localStorage.getItem('dhkex_persistent_keys') || '{}');
        
        for (const [keypairId, storageData] of Object.entries(savedKeys)) {
            // Skip if already loaded in session
            if (state.keypairs.find(k => k.id === keypairId)) continue;
            
            let keyData;
            
            if (storageData.encrypted) {
                // Skip encrypted keys - user must manually load them
                continue;
            } else {
                keyData = storageData.data;
            }
            
            // Import the keys
            const keypairData = await importKeypairFromJWK(keyData);
            state.keypairs.push(keypairData);
        }
        
        if (state.keypairs.length > 0 && !state.activeKeypairId) {
            state.activeKeypairId = state.keypairs[state.keypairs.length - 1].id;
        }
    } catch (e) {
        console.error('Error loading persistent keypairs:', e);
    }
}
