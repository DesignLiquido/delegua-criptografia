import { noNode, nodeCrypto, noNavegador, stringToBuffer, bufferToHex, bufferToString } from "./comum";

/*
 * AES-256-GCM com a interface da realização llvm: `criptografarAes256(texto, chave, iv)` retorna
 * texto em hexadecimal (dados cifrados seguidos da etiqueta de autenticação de 16 bytes). A chave
 * AES é o SHA-256 de `chave`, e o nonce de 12 bytes, os primeiros 12 bytes do MD5 de `iv` (zeros
 * se `iv` for vazio). Assim, o que uma realização cifra, a outra decifra.
 *
 * A forma anterior do node continua aceita: `criptografarAes256(texto, chave)` (sem `iv`) retorna
 * `{ textoCriptografado, iv }`, com dados em Base64 e IV aleatório em hexadecimal, e
 * `descriptografarAes256` também decifra esse formato.
 */

function hexParaBytes(hex: string): Uint8Array | null {
    if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
    return new Uint8Array((hex.match(/.{2}/g) || []).map((byte) => parseInt(byte, 16)));
}

/** Chave e nonce da realização llvm (SHA-256 da chave; 12 primeiros bytes do MD5 do `iv`). */
function chaveENonceLlvm(chave: string, iv: string | null): { chave: Buffer; nonce: Buffer } {
    const nonce = iv ? nodeCrypto.createHash('md5').update(iv, 'utf8').digest().subarray(0, 12) : Buffer.alloc(12);
    return { chave: nodeCrypto.createHash('sha256').update(chave, 'utf8').digest(), nonce };
}

function cifrarLlvm(texto: string, chave: string, iv: string | null): string {
    const { chave: chaveAes, nonce } = chaveENonceLlvm(chave, iv);
    const cifra = nodeCrypto.createCipheriv('aes-256-gcm', chaveAes, nonce);
    const dados = Buffer.concat([cifra.update(texto, 'utf8'), cifra.final()]);
    return Buffer.concat([dados, cifra.getAuthTag()]).toString('hex');
}

function decifrarLlvm(textoCriptografado: string, chave: string, iv: string | null): string | null {
    const bytes = hexParaBytes(textoCriptografado);
    if (!bytes || bytes.length < 16) return null;
    try {
        const { chave: chaveAes, nonce } = chaveENonceLlvm(chave, iv);
        const decifra = nodeCrypto.createDecipheriv('aes-256-gcm', chaveAes, nonce);
        decifra.setAuthTag(Buffer.from(bytes.subarray(bytes.length - 16)));
        return decifra.update(Buffer.from(bytes.subarray(0, bytes.length - 16)), undefined, 'utf8') + decifra.final('utf8');
    } catch {
        return null;
    }
}

/** Formato anterior do node: chave com até 32 caracteres, completada com zeros; IV em hexadecimal; dados em Base64. */
function decifrarFormatoAnterior(textoCriptografado: string, chave: string, ivHex: string): string | null {
    try {
        const chaveBuffer = Buffer.alloc(32);
        chaveBuffer.write(chave.slice(0, 32));
        const combinado = Buffer.from(textoCriptografado, 'base64');
        const decifra = nodeCrypto.createDecipheriv('aes-256-gcm', chaveBuffer, Buffer.from(ivHex, 'hex'));
        decifra.setAuthTag(combinado.subarray(combinado.length - 16));
        return decifra.update(combinado.subarray(0, combinado.length - 16), undefined, 'utf8') + decifra.final('utf8');
    } catch {
        return null;
    }
}

/**
 * Criptografa um texto usando AES-256-GCM.
 * @param texto Texto a ser criptografado.
 * @param chave Texto do qual a chave AES é derivada.
 * @param iv Texto do qual o vetor de inicialização é derivado. Sem ele (chamada com dois
 *           argumentos), vale a forma anterior do node, com IV aleatório.
 * @returns Texto em hexadecimal; na forma anterior, `{ textoCriptografado, iv }`.
 */
export async function criptografarAes256(
    interpretador: any,
    texto: string,
    chave: string,
    iv?: string | Uint8Array | null
): Promise<string | { textoCriptografado: string; iv: string }> {
    if (iv === undefined || iv instanceof Uint8Array) {
        return criptografarAes256FormatoAnterior(texto, chave, iv);
    }

    if (noNode && nodeCrypto) {
        return cifrarLlvm(texto, chave, iv);
    }

    if (noNavegador && crypto.subtle) {
        const chaveAes = await crypto.subtle.digest('SHA-256', stringToBuffer(chave));
        const nonce = iv ? await md5Navegador(iv) : new Uint8Array(12);
        const chaveCripto = await crypto.subtle.importKey('raw', chaveAes, { name: 'AES-GCM' }, false, ['encrypt']);
        const cifrado = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, chaveCripto, stringToBuffer(texto));
        return bufferToHex(cifrado);
    }

    throw new Error('Criptografia AES-256 não disponível neste ambiente');
}

/** A Web Crypto não tem MD5: sem ela, o `iv` não pode ser derivado como na realização llvm. */
async function md5Navegador(_iv: string): Promise<Uint8Array> {
    throw new Error('Criptografia AES-256 com vetor de inicialização (MD5) não disponível neste ambiente');
}

async function criptografarAes256FormatoAnterior(
    texto: string,
    chave: string,
    vetorInicializacao?: Uint8Array
): Promise<{ textoCriptografado: string; iv: string }> {
    if (noNode && nodeCrypto) {
        const chaveBuffer = Buffer.alloc(32);
        chaveBuffer.write(chave.slice(0, 32));
        const iv = vetorInicializacao || nodeCrypto.randomBytes(12);
        const cifra = nodeCrypto.createCipheriv('aes-256-gcm', chaveBuffer, iv);
        const dados = Buffer.concat([cifra.update(texto, 'utf8'), cifra.final()]);
        return {
            textoCriptografado: Buffer.concat([dados, cifra.getAuthTag()]).toString('base64'),
            iv: Buffer.from(iv).toString('hex'),
        };
    }

    if (noNavegador && crypto.subtle) {
        const chaveBuffer = stringToBuffer(chave.slice(0, 32).padEnd(32, '0'));
        const chaveCripto = await crypto.subtle.importKey('raw', chaveBuffer, { name: 'AES-GCM' }, false, ['encrypt']);
        const iv = vetorInicializacao || crypto.getRandomValues(new Uint8Array(12));
        const cifrado = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, chaveCripto, stringToBuffer(texto));
        return {
            textoCriptografado: btoa(String.fromCharCode(...new Uint8Array(cifrado))),
            iv: bufferToHex(iv),
        };
    }

    throw new Error('Criptografia AES-256 não disponível neste ambiente');
}

/**
 * Descriptografa um texto criptografado com AES-256-GCM: o resultado hexadecimal de
 * `criptografarAes256(texto, chave, iv)`, como na realização llvm, ou o `textoCriptografado`
 * (Base64) da forma anterior, com o `iv` (hexadecimal) que ela retornou.
 * @returns O texto, ou `nulo` se não puder ser decifrado com a chave e o `iv` informados.
 */
export async function descriptografarAes256(
    interpretador: { resolverValor?: (valor: any) => any },
    textoCriptografado: string,
    chave: string,
    iv: string
): Promise<string | null> {
    const resolver = (valor: any) => (interpretador?.resolverValor ? interpretador.resolverValor(valor) : valor);
    const textoResolvido: string = resolver(textoCriptografado);
    const chaveResolvida: string = resolver(chave);
    const ivResolvido: string | null = resolver(iv) ?? null;

    if (noNode && nodeCrypto) {
        // O GCM autentica os dados: decifrar no formato errado falha, e o outro é tentado.
        return (
            decifrarLlvm(textoResolvido, chaveResolvida, ivResolvido) ??
            (ivResolvido ? decifrarFormatoAnterior(textoResolvido, chaveResolvida, ivResolvido) : null)
        );
    }

    if (noNavegador && crypto.subtle) {
        try {
            const chaveBuffer = stringToBuffer(chaveResolvida.slice(0, 32).padEnd(32, '0'));
            const chaveCripto = await crypto.subtle.importKey('raw', chaveBuffer, { name: 'AES-GCM' }, false, ['decrypt']);
            const ivBuffer = hexParaBytes(ivResolvido ?? '') ?? new Uint8Array(12);
            const cifrado = Uint8Array.from(atob(textoResolvido), (c) => c.charCodeAt(0));
            return bufferToString(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ivBuffer }, chaveCripto, cifrado.buffer));
        } catch {
            return null;
        }
    }

    throw new Error('Descriptografia AES-256 não disponível neste ambiente');
}
