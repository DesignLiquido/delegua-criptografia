import { md5, sha1, sha256, hmacSha256, hmacSha512, sha512 } from "./hashes";
import { gerarBytesAleatorios, gerarTextoAleatorio, gerarUuid } from "./aleatorios";
import { codificarBase64, decodificarBase64 } from "./base64";
import { criptografarAes256, descriptografarAes256 } from "./aes";
import {
    assinarRsa,
    criptografarRsa,
    derivarChavePublicaRsa,
    descriptografarRsa,
    gerarChavePrivadaRsa,
    gerarParChavesRsa,
    gerarParChavesRsaAssinatura,
    verificarAssinaturaRsa,
} from "./rsa";
import { derivarChavePbkdf2 } from "./pbkdf2";
import { cifrarXor, decifrarRotN, decifrarXor, rot13, rotN } from "./educacionais";
import { gerarSalt } from "./salt";
import { criptografarEmMeninoDoAcre, descriptografarDeMeninoDoAcre } from "./menino-do-acre";

export const DeleguaModuloCriptografia = {
    md5: {
        tipoRetorno: 'texto',
        funcao: md5,
        argumentos: [{ nome: 'texto', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.md5(texto)\`\n\n` +
            'Gera uma dispersão (_hash_) MD5 de um texto.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var meuTexto = "Olá Mundo"\n' +
            `escreva(criptografia.md5(meuTexto)) // "7141e6862d77e5c2a8e2f60a77a153cd"\n`,
        exemploCodigo: 'criptografia.md5("Meu texto")',
    },
    sha1: {
        tipoRetorno: 'texto',
        funcao: sha1,
        argumentos: [{ nome: 'texto', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.sha1(texto)\`\n\n` +
            'Gera uma dispersão (_hash_) SHA-1 de um texto.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var meuTexto = "Olá Mundo"\n' +
            `escreva(criptografia.sha1(meuTexto)) // Gera um hash SHA-1\n` +
            '```\n',
        exemploCodigo: 'criptografia.sha1("Meu texto")'
    },
    sha256: {
        tipoRetorno: 'texto',
        funcao: sha256,
        argumentos: [{ nome: 'texto', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.sha256(texto)\`\n\n` +
            'Gera uma dispersão (_hash_) SHA-256 de um texto.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var meuTexto = "Olá Mundo"\n' +
            `escreva(criptografia.sha256(meuTexto)) // Gera um hash SHA-256\n` +
            '```\n',
        exemploCodigo: 'criptografia.sha256("Meu texto")'
    },
    sha512: {
        tipoRetorno: 'texto',
        funcao: sha512,
        argumentos: [{ nome: 'texto', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.sha512(texto)\`\n\n` +
            'Gera uma dispersão (_hash_) SHA-512 de um texto.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var meuTexto = "Olá Mundo"\n' +
            `escreva(criptografia.sha512(meuTexto)) // Gera um hash SHA-512\n` +
            '```\n',
        exemploCodigo: 'criptografia.sha512("Meu texto")'
    },
    hmacSha256: {
        tipoRetorno: 'texto',
        funcao: hmacSha256,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'chave', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.hmacSha256(texto, chave)\`\n\n` +
            'Gera um código de autenticação de mensagem (HMAC) usando SHA-256.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var mensagem = "mensagem"\n' +
            'var chave = "chave-secreta"\n' +
            `escreva(criptografia.hmacSha256(mensagem, chave)) // Gera um HMAC SHA-256\n` +
            '```\n',
        exemploCodigo: 'criptografia.hmacSha256("mensagem", "chave-secreta")'
    },
    hmacSha512: {
        tipoRetorno: 'texto',
        funcao: hmacSha512,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'chave', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.hmacSha512(texto, chave)\`\n\n` +
            'Gera um código de autenticação de mensagem (HMAC) usando SHA-512.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var mensagem = "mensagem"\n' +
            'var chave = "chave-secreta"\n' +
            `escreva(criptografia.hmacSha512(mensagem, chave)) // Gera um HMAC SHA-512\n` +
            '```\n',
        exemploCodigo: 'criptografia.hmacSha512("mensagem", "chave-secreta")'
    },
    gerarBytesAleatorios: {
        tipoRetorno: 'texto',
        funcao: gerarBytesAleatorios,
        argumentos: [{ nome: 'tamanho', tipo: 'inteiro' }],
        documentacao:
            `# \`criptografia.gerarBytesAleatorios(tamanho)\`\n\n` +
            'Gera bytes aleatórios criptograficamente seguros, em texto hexadecimal (o dobro de caracteres).\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var bytes = criptografia.gerarBytesAleatorios(16)\n' +
            `escreva(bytes) // 16 bytes aleatórios, em 32 caracteres hexadecimais\n` +
            '```\n',
        exemploCodigo: 'criptografia.gerarBytesAleatorios(16)'
    },
    gerarTextoAleatorio: {
        tipoRetorno: 'texto',
        funcao: gerarTextoAleatorio,
        argumentos: [{ nome: 'tamanho', tipo: 'inteiro' }],
        documentacao:
            `# \`criptografia.gerarTextoAleatorio(tamanho)\`\n\n` +
            'Gera uma string aleatória em formato hexadecimal.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var textoAleatorio = criptografia.gerarTextoAleatorio(16)\n' +
            `escreva(textoAleatorio) // Gera texto hexadecimal aleatório de 16 bytes\n` +
            '```\n',
        exemploCodigo: 'criptografia.gerarTextoAleatorio(16)'
    },
    gerarUuid: {
        tipoRetorno: 'texto',
        funcao: gerarUuid,
        argumentos: [],
        documentacao:
            `# \`criptografia.gerarUuid()\`\n\n` +
            'Gera um identificador único universal (UUID) versão 4.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var uuid = criptografia.gerarUuid()\n' +
            `escreva(uuid) // Ex: "f47ac10b-58cc-4372-a567-0e02b2c3d479"\n` +
            '```\n',
        exemploCodigo: 'criptografia.gerarUuid()'
    },
    codificarBase64: {
        tipoRetorno: 'texto',
        funcao: codificarBase64,
        argumentos: [{ nome: 'texto', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.codificarBase64(texto)\`\n\n` +
            'Codifica um texto em formato Base64.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var texto = "Texto para codificar"\n' +
            `escreva(criptografia.codificarBase64(texto)) // Retorna texto em Base64\n` +
            '```\n',
        exemploCodigo: 'criptografia.codificarBase64("Texto para codificar")'
    },
    decodificarBase64: {
        tipoRetorno: 'texto',
        funcao: decodificarBase64,
        argumentos: [{ nome: 'textoBase64', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.decodificarBase64(textoBase64)\`\n\n` +
            'Decodifica um texto em formato Base64.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var codificado = criptografia.codificarBase64("Olá")\n' +
            `var decodificado = criptografia.decodificarBase64(codificado)\n` +
            `escreva(decodificado) // "Olá"\n` +
            '```\n',
        exemploCodigo: 'criptografia.decodificarBase64("VGV4dG8gY29kaWZpY2Fkbw==")'
    },
    criptografarAes256: {
        // Chamada com dois argumentos: forma anterior do node, que retorna um dicionário.
        tipoRetorno: 'qualquer',
        tipoRetornoPublicado: 'texto',
        funcao: criptografarAes256,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'chave', tipo: 'texto' }
        ],
        argumentosPublicados: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'chave', tipo: 'texto' },
            { nome: 'iv', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.criptografarAes256(texto, chave, iv)\`\n\n` +
            'Criptografa um texto usando AES-256-GCM (modo autenticado), como na realização llvm.\n' +
            'A chave AES é o SHA-256 de `chave`, e o vetor de inicialização, os 12 primeiros bytes do MD5 de `iv`.\n' +
            'Retorna os dados cifrados seguidos da etiqueta de autenticação, em hexadecimal.\n\n' +
            'Sem `iv`, vale a forma anterior do node: o resultado é um dicionário com `textoCriptografado` (Base64) e `iv` (hexadecimal, aleatório).\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var cifrado = criptografia.criptografarAes256("Mensagem secreta", "minha-chave", "meu-iv")\n' +
            `escreva(cifrado) // Texto hexadecimal\n` +
            '```\n',
        exemploCodigo: 'criptografia.criptografarAes256("Mensagem secreta", "minha-chave", "meu-iv")'
    },
    descriptografarAes256: {
        tipoRetorno: 'texto',
        funcao: descriptografarAes256,
        argumentos: [
            { nome: 'textoCriptografado', tipo: 'texto' },
            { nome: 'chave', tipo: 'texto' },
            { nome: 'iv', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.descriptografarAes256(textoCriptografado, chave, iv)\`\n\n` +
            'Descriptografa um texto criptografado com AES-256-GCM por `criptografarAes256(texto, chave, iv)`,\n' +
            'com a mesma chave e o mesmo `iv`. Retorna `nulo` se o texto não puder ser decifrado.\n' +
            'Também decifra a forma anterior do node: `textoCriptografado` e `iv` do dicionário que ela retornava.\n\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var cifrado = criptografia.criptografarAes256("Mensagem secreta", "minha-chave", "meu-iv")\n' +
            `var descriptografado = criptografia.descriptografarAes256(cifrado, "minha-chave", "meu-iv")\n` +
            `escreva(descriptografado) // "Mensagem secreta"\n` +
            '```\n',
        exemploCodigo: 'criptografia.descriptografarAes256(textoCriptografado, chave, iv)'
    },
    gerarParChavesRsa: {
        tipoRetorno: 'dicionário',
        funcao: gerarParChavesRsa,
        argumentos: [{ nome: 'tamanhoChave', tipo: 'inteiro' }],
        documentacao:
            `# \`criptografia.gerarParChavesRsa(tamanhoChave)\`\n\n` +
            'Gera um par de chaves RSA (pública e privada).\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var par = criptografia.gerarParChavesRsa(2048)\n' +
            `escreva(par.chavePublica) // Chave pública em formato PEM\n` +
            `escreva(par.chavePrivada) // Chave privada em formato PEM\n` +
            '```\n',
        exemploCodigo: 'criptografia.gerarParChavesRsa(2048)'
    },
    gerarParChavesRsaAssinatura: {
        tipoRetorno: 'dicionário',
        funcao: gerarParChavesRsaAssinatura,
        argumentos: [{ nome: 'tamanhoModulo', tipo: 'inteiro' }],
        documentacao:
            `# \`criptografia.gerarParChavesRsaAssinatura(tamanhoModulo)\`\n\n` +
            'Gera um par de chaves RSA (pública e privada) para assinatura digital.\n' +
            '\n\n ## Exemplo de Código\n' +
            'var criptografia = importar("criptografia")\n' +
            'var par = criptografia.gerarParChavesRsaAssinatura(2048)\n' +
            'var documento = "Texto importante"\n' +
            'var assinatura = criptografia.assinarRsa(documento, par.chavePrivada)\n' +
            'var valida = criptografia.verificarAssinaturaRsa(documento, assinatura, par.chavePublica)\n' +
            `escreva(valida) // verdadeiro\n` +
            '```\n',
        exemploCodigo: 'criptografia.gerarParChavesRsa(2048)'
    },
    gerarChavePrivadaRsa: {
        tipoRetorno: 'texto',
        funcao: gerarChavePrivadaRsa,
        argumentos: [{ nome: 'bits', tipo: 'inteiro' }],
        documentacao:
            `# \`criptografia.gerarChavePrivadaRsa(bits)\`\n\n` +
            'Gera uma chave privada RSA com o número de bits informado, em formato PEM.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var privada = criptografia.gerarChavePrivadaRsa(2048)\n' +
            'var publica = criptografia.derivarChavePublicaRsa(privada)\n' +
            '```\n',
        exemploCodigo: 'criptografia.gerarChavePrivadaRsa(2048)'
    },
    derivarChavePublicaRsa: {
        tipoRetorno: 'texto',
        funcao: derivarChavePublicaRsa,
        argumentos: [{ nome: 'chavePrivada', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.derivarChavePublicaRsa(chavePrivada)\`\n\n` +
            'Chave pública RSA (PEM) correspondente à chave privada.\n',
        exemploCodigo: 'criptografia.derivarChavePublicaRsa(chavePrivada)'
    },
    descriptografarRsa: {
        tipoRetorno: 'texto',
        funcao: descriptografarRsa,
        argumentos: [
            { nome: 'textoCriptografado', tipo: 'texto' },
            { nome: 'chavePrivada', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.descriptografarRsa(textoCriptografado, chavePrivada)\`\n\n` +
            'Decifra, com a chave privada RSA, o texto produzido por `criptografarRsa`.\n',
        exemploCodigo: 'criptografia.descriptografarRsa(criptografado, chavePrivada)'
    },
    criptografarRsa: {
        tipoRetorno: 'texto',
        funcao: criptografarRsa,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'chavePublica', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.criptografarRsa(texto, chavePublica)\`\n\n` +
            'Criptografa um texto usando uma chave pública RSA.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var par = criptografia.gerarParChavesRsa(2048)\n' +
            'var texto = "Mensagem confidencial"\n' +
            `var criptografado = criptografia.criptografarRsa(texto, par.chavePublica)\n` +
            `escreva(criptografado) // RSA-OAEP com SHA-256, em hexadecimal\n` +
            '```\n',
        exemploCodigo: 'criptografia.criptografarRsa("Mensagem confidencial", chavePublica)'
    },
    assinarRsa: {
        tipoRetorno: 'texto',
        funcao: assinarRsa,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'chavePrivada', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.assinarRsa(texto, chavePrivada)\`\n\n` +
            'Assina digitalmente um texto usando uma chave privada RSA.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var par = criptografia.gerarParChavesRsa(2048)\n' +
            'var texto = "Documento importante"\n' +
            `var assinatura = criptografia.assinarRsa(texto, par.chavePrivada)\n` +
            `escreva(assinatura) // Assinatura (SHA-256), em hexadecimal\n` +
            '```\n',
        exemploCodigo: 'criptografia.assinarRsa("Documento importante", chavePrivada)'
    },
    verificarAssinaturaRsa: {
        tipoRetorno: 'lógico',
        funcao: verificarAssinaturaRsa,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'assinatura', tipo: 'texto' },
            { nome: 'chavePublica', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.verificarAssinaturaRsa(texto, assinatura, chavePublica)\`\n\n` +
            'Verifica uma assinatura digital usando uma chave pública RSA.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var par = criptografia.gerarParChavesRsa(2048)\n' +
            'var texto = "Documento importante"\n' +
            'var assinatura = criptografia.assinarRsa(texto, par.chavePrivada)\n' +
            `var valida = criptografia.verificarAssinaturaRsa(texto, assinatura, par.chavePublica)\n` +
            `escreva(valida) // verdadeiro\n` +
            '```\n',
        exemploCodigo: 'criptografia.verificarAssinaturaRsa(texto, assinatura, chavePublica)'
    },
    derivarChavePbkdf2: {
        tipoRetorno: 'texto',
        funcao: derivarChavePbkdf2,
        argumentos: [
            { nome: 'senha', tipo: 'texto' },
            { nome: 'sal', tipo: 'texto' },
            { nome: 'iteracoes', tipo: 'inteiro', opcional: true, valorPadrao: 100000 },
            { nome: 'tamanhoChave', tipo: 'inteiro', opcional: true, valorPadrao: 32 }
        ],
        documentacao:
            `# \`criptografia.derivarChavePbkdf2(senha, sal, iteracoes?, tamanhoChave?)\`\n\n` +
            'Deriva uma chave a partir de uma senha usando PBKDF2 (Password-Based Key Derivation Function 2, ou Função de Derivação de Chave Baseada em Senha versão 2).\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var senha = "minha_senha"\n' +
            'var sal = criptografia.gerarSalt()\n' +
            `var chave = criptografia.derivarChavePbkdf2(senha, sal)\n` +
            `escreva(chave) // Chave derivada em hexadecimal\n` +
            '```\n',
        exemploCodigo: 'criptografia.derivarChavePbkdf2("minha_senha", sal)'
    },
    gerarSalt: {
        tipoRetorno: 'texto',
        funcao: gerarSalt,
        argumentos: [
            { nome: 'tamanho', tipo: 'inteiro', opcional: true, valorPadrao: 16 }
        ],
        documentacao:
            `# \`criptografia.gerarSalt(tamanho?)\`\n\n` +
            'Gera um salt (valor aleatório) para uso em derivação de chaves.\n' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var salt = criptografia.gerarSalt()\n' +
            `escreva(salt) // Salt aleatório em hexadecimal\n` +
            'var saltCustomizado = criptografia.gerarSalt(32)\n' +
            `escreva(saltCustomizado) // Salt de 32 bytes em hexadecimal\n` +
            '```\n',
        exemploCodigo: 'criptografia.gerarSalt()'
    },
    // Cifras Clássicas (Educacionais)
    cifrarXor: {
        tipoRetorno: 'texto',
        funcao: cifrarXor,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'chave', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.cifrarXor(texto, chave)\`\n\n` +
            'Cifra um texto usando operação XOR bit a bit.\n' +
            '⚠️ ATENÇÃO: Apenas para fins educacionais! NÃO é segura para dados sensíveis.\n\n' +
            '## Exemplo de Código\n\n' +
            '```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var texto = "Mensagem secreta"\n' +
            'var chave = "minhaChave"\n' +
            'var cifrado = criptografia.cifrarXor(texto, chave)\n' +
            'escreva(cifrado) // Retorna em hexadecimal\n' +
            'var original = criptografia.decifrarXor(cifrado, chave)\n' +
            'escreva(original) // "Mensagem secreta"\n' +
            '```\n',
        exemploCodigo: 'criptografia.cifrarXor("Hello", "key")'
    },
    decifrarXor: {
        tipoRetorno: 'texto',
        funcao: decifrarXor,
        argumentos: [
            { nome: 'textoHex', tipo: 'texto' },
            { nome: 'chave', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.decifrarXor(textoHex, chave)\`\n\n` +
            'Decifra um texto que foi cifrado com XOR.\n' +
            'Como XOR é uma operação simétrica, usar a mesma chave reverte a cifragem.\n\n' +
            '## Exemplo de Código\n\n' +
            '```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var cifrado = "2e0b1c..." // Resultado de cifrarXor\n' +
            'var chave = "minhaChave"\n' +
            'var original = criptografia.decifrarXor(cifrado, chave)\n' +
            'escreva(original)\n' +
            '```\n',
        exemploCodigo: 'criptografia.decifrarXor(textoCifrado, "key")'
    },
    rot13: {
        tipoRetorno: 'texto',
        funcao: rot13,
        argumentos: [
            { nome: 'texto', tipo: 'texto' }
        ],
        documentacao:
            `# \`criptografia.rot13(texto)\`\n\n` +
            'Aplica a cifra ROT13 que desloca cada letra em 13 posições no alfabeto.\n' +
            '⚠️ ATENÇÃO: Apenas para fins educacionais! Muito fácil de quebrar.\n' +
            'Como ROT13 desloca 13 posições em um alfabeto de 26 letras, ' +
            'aplicar duas vezes retorna o texto original.\n\n' +
            '## Exemplo de Código\n\n' +
            '```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var texto = "Hello World"\n' +
            'var cifrado = criptografia.rot13(texto)\n' +
            'escreva(cifrado) // "Uryyb Jbeyq"\n' +
            '// Aplicar novamente para decifrar\n' +
            'var original = criptografia.rot13(cifrado)\n' +
            'escreva(original) // "Hello World"\n' +
            '```\n',
        exemploCodigo: 'criptografia.rot13("Hello World")'
    },
    rotN: {
        tipoRetorno: 'texto',
        funcao: rotN,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'deslocamento', tipo: 'inteiro' }
        ],
        documentacao:
            `# \`criptografia.rotN(texto, deslocamento)\`\n\n` +
            'Cifra de César - desloca letras por N posições no alfabeto.\n' +
            '⚠️ ATENÇÃO: Apenas para fins educacionais!\n' +
            'Generalização do ROT13 que permite escolher o deslocamento.\n\n' +
            '## Exemplo de Código\n\n' +
            '```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var texto = "ABC"\n' +
            'var cifrado = criptografia.rotN(texto, 3)\n' +
            'escreva(cifrado) // "DEF"\n' +
            '// Decifrar com deslocamento negativo\n' +
            'var original = criptografia.rotN(cifrado, -3)\n' +
            'escreva(original) // "ABC"\n' +
            '```\n',
        exemploCodigo: 'criptografia.rotN("Hello", 5)'
    },
    decifrarRotN: {
        tipoRetorno: 'texto',
        funcao: decifrarRotN,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'deslocamento', tipo: 'inteiro' }
        ],
        documentacao:
            `# \`criptografia.decifrarRotN(texto, deslocamento)\`\n\n` +
            'Decifra um texto cifrado com ROT-N (Cifra de César).\n' +
            'Aplica o deslocamento inverso para recuperar o texto original.\n\n' +
            '## Exemplo de Código\n\n' +
            '```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var cifrado = "Khoor" // "Hello" com ROT-3\n' +
            'var original = criptografia.decifrarRotN(cifrado, 3)\n' +
            'escreva(original) // "Hello"\n' +
            '```\n',
        exemploCodigo: 'criptografia.decifrarRotN(textoCifrado, 5)'
    },
    criptografarEmMeninoDoAcre: {
        tipoRetorno: 'texto',
        funcao: criptografarEmMeninoDoAcre,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'opcoes', tipo: 'dicionário', opcional: true }
        ],
        // A realização llvm tem só o tema rúnico, sem opções.
        argumentosPublicados: [{ nome: 'texto', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.criptografarEmMeninoDoAcre(texto)\`\n\n` +
            'Criptografa texto latino (a–z, A–Z) em símbolos do tema escolhido (rúnico ou alquímico).' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var texto = "Busquem conhecimento"\n' +
            `var cifrado = criptografia.criptografarEmMeninoDoAcre(texto, {"tema": "alquimico"})\n` +
            `escreva(cifrado) // Texto criptografado em símbolos\n` +
            '```\n',
        exemploCodigo: 'criptografia.criptografarEmMeninoDoAcre(texto)'
    },
    descriptografarDeMeninoDoAcre: {
        tipoRetorno: 'texto',
        funcao: descriptografarDeMeninoDoAcre,
        argumentos: [
            { nome: 'texto', tipo: 'texto' },
            { nome: 'opcoes', tipo: 'dicionário', opcional: true }
        ],
        // A realização llvm tem só o tema rúnico, sem opções.
        argumentosPublicados: [{ nome: 'texto', tipo: 'texto' }],
        documentacao:
            `# \`criptografia.descriptografarDeMeninoDoAcre(texto)\`\n\n` +
            'Descriptografa texto cifrado em símbolos do tema escolhido (rúnico ou alquímico) de volta para texto latino.' +
            '\n\n ## Exemplo de Código\n' +
            '\n\n```delegua\n' +
            'var criptografia = importar("criptografia")\n' +
            'var cifrado = "⚛️🔺..." // Texto cifrado em símbolos\n' +
            `var original = criptografia.descriptografarDeMeninoDoAcre(cifrado, {"tema": "alquimico"})\n` +
            `escreva(original) // "Busquem conhecimento"\n` +
            '```\n',
        exemploCodigo: 'criptografia.descriptografarDeMeninoDoAcre(texto)'
    }
}
