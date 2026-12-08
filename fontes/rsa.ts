import { noNode, nodeCrypto, noNavegador, stringToBuffer, bufferToString, bufferToHex } from "./comum";

/**
 * Gera um par de chaves RSA (pública e privada).
 * No Node.js, retorna strings PEM. No navegador, retorna CryptoKey objects.
 * @param tamanhoModulo Tamanho do módulo em bits (padrão: 2048)
 * @returns Objeto contendo as chaves pública e privada
 */
export async function gerarParChavesRsa(interpretador: any, tamanhoModulo: number = 2048): Promise<{
    chavePublica: any;
    chavePrivada: any;
}> {
    if (noNode && nodeCrypto) {
        const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('rsa', {
            modulusLength: tamanhoModulo,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });
        
        return { chavePublica: publicKey, chavePrivada: privateKey };
    }
    
    if (noNavegador && crypto.subtle) {
        // Para navegadores, geramos chaves RSA-OAEP para criptografia
        const keyPair = await crypto.subtle.generateKey(
            {
                name: 'RSA-OAEP',
                modulusLength: tamanhoModulo,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: 'SHA-256'
            },
            true,
            ['encrypt', 'decrypt']
        );
        
        return { chavePublica: keyPair.publicKey, chavePrivada: keyPair.privateKey };
    }
    
    throw new Error('Geração de chaves RSA não disponível neste ambiente');
}

/**
 * Gera um par de chaves RSA para assinatura digital.
 * No Node.js, retorna strings PEM. No navegador, retorna CryptoKey objects.
 * @param tamanhoModulo Tamanho do módulo em bits (padrão: 2048)
 * @returns Objeto contendo as chaves pública e privada para assinatura
 */
export async function gerarParChavesRsaAssinatura(interpretador: any, tamanhoModulo: number = 2048): Promise<{
    chavePublica: any;
    chavePrivada: any;
}> {
    if (noNode && nodeCrypto) {
        const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('rsa', {
            modulusLength: tamanhoModulo,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });
        
        return { chavePublica: publicKey, chavePrivada: privateKey };
    }
    
    if (noNavegador && crypto.subtle) {
        // Para navegadores, geramos chaves RSA-PSS para assinatura
        const keyPair = await crypto.subtle.generateKey(
            {
                name: 'RSA-PSS',
                modulusLength: tamanhoModulo,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: 'SHA-256'
            },
            true,
            ['sign', 'verify']
        );
        
        return { chavePublica: keyPair.publicKey, chavePrivada: keyPair.privateKey };
    }
    
    throw new Error('Geração de chaves RSA para assinatura não disponível neste ambiente');
}

/*
 * Como na realização llvm: criptografia RSA-OAEP com SHA-256 e assinatura PKCS#1 v1.5 com SHA-256,
 * com resultados em hexadecimal. Para que dados gravados antes continuem legíveis, a
 * descriptografia e a verificação também aceitam Base64 e, na descriptografia, OAEP com SHA-1
 * (o padrão anterior do node).
 */

/** Interpretações possíveis de um texto codificado: hexadecimal e Base64, nesta ordem. */
function decodificacoesPossiveis(texto: string): Buffer[] {
    const resultado: Buffer[] = [];
    if (typeof texto !== 'string' || texto.length === 0) return resultado;
    if (texto.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(texto)) resultado.push(Buffer.from(texto, 'hex'));
    if (/^[A-Za-z0-9+/]+={0,2}$/.test(texto)) resultado.push(Buffer.from(texto, 'base64'));
    return resultado;
}

/** Bytes de um texto hexadecimal ou Base64, para a Web Crypto. */
function bytesNavegador(texto: string): Uint8Array {
    if (texto.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(texto)) {
        return new Uint8Array((texto.match(/.{2}/g) || []).map((byte) => parseInt(byte, 16)));
    }
    return Uint8Array.from(atob(texto), (c) => c.charCodeAt(0));
}

/**
 * Criptografa um texto usando uma chave pública RSA (OAEP com SHA-256).
 * @param texto Texto a ser criptografado
 * @param chavePublica Chave pública RSA em formato PEM (Node.js) ou CryptoKey (Browser)
 * @returns Texto criptografado em hexadecimal, ou `nulo` em caso de falha
 */
export async function criptografarRsa(interpretador: any, texto: string, chavePublica: any): Promise<string | null> {
    if (noNode && nodeCrypto && typeof chavePublica === 'string') {
        try {
            return nodeCrypto
                .publicEncrypt({ key: chavePublica, oaepHash: 'sha256' }, Buffer.from(texto, 'utf8'))
                .toString('hex');
        } catch {
            return null;
        }
    }

    if (noNavegador && crypto.subtle) {
        try {
            const criptografado = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, chavePublica, stringToBuffer(texto));
            return bufferToHex(criptografado);
        } catch {
            return null;
        }
    }

    throw new Error('Criptografia RSA não disponível neste ambiente');
}

/**
 * Descriptografa um texto usando uma chave privada RSA.
 * @param textoCriptografado Texto criptografado em hexadecimal (ou em Base64, formato anterior)
 * @param chavePrivada Chave privada RSA em formato PEM (Node.js) ou CryptoKey (Browser)
 * @returns Texto descriptografado, ou `nulo` em caso de falha
 */
export async function descriptografarRsa(
    interpretador: { resolverValor?: (valor: any) => any },
    textoCriptografado: any,
    chavePrivada: any
): Promise<string | null> {
    const resolver = (valor: any) => (interpretador?.resolverValor ? interpretador.resolverValor(valor) : valor);
    const chavePrivadaResolvida = resolver(chavePrivada);
    const textoCriptografadoResolvido = resolver(textoCriptografado);

    if (noNode && nodeCrypto) {
        for (const dados of decodificacoesPossiveis(textoCriptografadoResolvido)) {
            for (const oaepHash of ['sha256', 'sha1']) {
                try {
                    return nodeCrypto
                        .privateDecrypt({ key: chavePrivadaResolvida, oaepHash }, dados)
                        .toString('utf8');
                } catch {
                    // Tenta a próxima combinação de codificação e de função de hash.
                }
            }
        }
        return null;
    }

    if (noNavegador && crypto.subtle) {
        try {
            const descriptografado = await crypto.subtle.decrypt(
                { name: 'RSA-OAEP' },
                chavePrivadaResolvida,
                bytesNavegador(textoCriptografadoResolvido)
            );
            return bufferToString(descriptografado);
        } catch {
            return null;
        }
    }

    throw new Error('Descriptografia RSA não disponível neste ambiente');
}

/**
 * Assina digitalmente um texto usando uma chave privada RSA (SHA-256).
 * IMPORTANTE: Para navegadores, use chaves geradas com gerarParChavesRsaAssinatura()
 * @param texto Texto a ser assinado
 * @param chavePrivada Chave privada RSA em formato PEM (Node.js) ou CryptoKey (Browser)
 * @returns Assinatura digital em hexadecimal, ou `nulo` em caso de falha
 */
export async function assinarRsa(interpretador: any, texto: string, chavePrivada: any): Promise<string | null> {
    if (noNode && nodeCrypto && typeof chavePrivada === 'string') {
        try {
            const assinador = nodeCrypto.createSign('SHA256');
            assinador.update(texto);
            assinador.end();
            return assinador.sign(chavePrivada, 'hex');
        } catch {
            return null;
        }
    }

    if (noNavegador && crypto.subtle) {
        // Verifica se a chave é do tipo correto (RSA-PSS)
        if (chavePrivada.algorithm && chavePrivada.algorithm.name !== 'RSA-PSS') {
            throw new Error('Para assinatura em navegadores, use chaves geradas com gerarParChavesRsaAssinatura()');
        }

        const assinatura = await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, chavePrivada, stringToBuffer(texto));
        return bufferToHex(assinatura);
    }

    throw new Error('Assinatura RSA não disponível neste ambiente');
}

/**
 * Verifica uma assinatura digital usando uma chave pública RSA.
 * IMPORTANTE: Para navegadores, use chaves geradas com gerarParChavesRsaAssinatura()
 * @param texto Texto original
 * @param assinatura Assinatura digital em hexadecimal (ou em Base64, formato anterior)
 * @param chavePublica Chave pública RSA em formato PEM (Node.js) ou CryptoKey (Browser)
 * @returns true se a assinatura for válida, false caso contrário
 */
export async function verificarAssinaturaRsa(
    interpretador: any,
    texto: string,
    assinatura: string,
    chavePublica: any
): Promise<boolean> {
    if (noNode && nodeCrypto && typeof chavePublica === 'string') {
        for (const dados of decodificacoesPossiveis(assinatura)) {
            try {
                const verificador = nodeCrypto.createVerify('SHA256');
                verificador.update(texto);
                verificador.end();
                if (verificador.verify(chavePublica, dados)) return true;
            } catch {
                // Tenta a próxima codificação.
            }
        }
        return false;
    }

    if (noNavegador && crypto.subtle) {
        // Verifica se a chave é do tipo correto (RSA-PSS)
        if (chavePublica.algorithm && chavePublica.algorithm.name !== 'RSA-PSS') {
            throw new Error('Para verificação em navegadores, use chaves geradas com gerarParChavesRsaAssinatura()');
        }

        try {
            return await crypto.subtle.verify(
                { name: 'RSA-PSS', saltLength: 32 },
                chavePublica,
                bytesNavegador(assinatura),
                stringToBuffer(texto)
            );
        } catch {
            return false;
        }
    }

    throw new Error('Verificação de assinatura RSA não disponível neste ambiente');
}

/** Codifica bytes DER em PEM, com linhas de 64 caracteres. */
function derParaPem(der: ArrayBuffer, rotulo: string): string {
    const base64 = btoa(String.fromCharCode(...new Uint8Array(der)));
    const linhas = base64.match(/.{1,64}/g) || [];
    return `-----BEGIN ${rotulo}-----\n${linhas.join('\n')}\n-----END ${rotulo}-----\n`;
}

/** Bytes DER de um texto PEM. */
function pemParaDer(pem: string): ArrayBuffer {
    const base64 = pem.replace(/-----(BEGIN|END) [^-]+-----/g, '').replace(/\s+/g, '');
    return Uint8Array.from(atob(base64), c => c.charCodeAt(0)).buffer;
}

/**
 * Gera uma chave privada RSA, em formato PEM (PKCS#8), como na realização llvm.
 * @param bits Tamanho do módulo, em bits.
 * @returns A chave privada em PEM.
 */
export async function gerarChavePrivadaRsa(interpretador: any, bits: number): Promise<string> {
    if (noNode && nodeCrypto) {
        const { privateKey } = nodeCrypto.generateKeyPairSync('rsa', {
            modulusLength: bits,
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
            publicKeyEncoding: { type: 'spki', format: 'pem' },
        });
        return privateKey;
    }

    if (noNavegador && crypto.subtle) {
        const par = await crypto.subtle.generateKey(
            { name: 'RSA-OAEP', modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
            true,
            ['encrypt', 'decrypt']
        );
        return derParaPem(await crypto.subtle.exportKey('pkcs8', par.privateKey), 'PRIVATE KEY');
    }

    throw new Error('Geração de chaves RSA não disponível neste ambiente');
}

/**
 * Chave pública RSA, em formato PEM (SPKI), correspondente a uma chave privada em PEM.
 * @param chavePrivada Chave privada RSA em PEM (PKCS#8 ou PKCS#1).
 * @returns A chave pública em PEM.
 */
export async function derivarChavePublicaRsa(interpretador: any, chavePrivada: string): Promise<string> {
    if (noNode && nodeCrypto) {
        return nodeCrypto.createPublicKey(chavePrivada).export({ type: 'spki', format: 'pem' });
    }

    if (noNavegador && crypto.subtle) {
        // A Web Crypto não deriva a chave pública: ela é montada a partir do módulo e do expoente.
        const privada = await crypto.subtle.importKey(
            'pkcs8',
            pemParaDer(chavePrivada),
            { name: 'RSA-OAEP', hash: 'SHA-256' },
            true,
            ['decrypt']
        );
        const { kty, n, e } = await crypto.subtle.exportKey('jwk', privada);
        const publica = await crypto.subtle.importKey(
            'jwk',
            { kty, n, e, ext: true },
            { name: 'RSA-OAEP', hash: 'SHA-256' },
            true,
            ['encrypt']
        );
        return derParaPem(await crypto.subtle.exportKey('spki', publica), 'PUBLIC KEY');
    }

    throw new Error('Derivação de chave pública RSA não disponível neste ambiente');
}
