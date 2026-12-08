import {
  criptografarEmMeninoDoAcre,
  descriptografarDeMeninoDoAcre,
} from "../fontes/menino-do-acre";

describe("Criptografia Menino do Acre", () => {
  test("criptografar e descriptografar com tema rúnico", () => {
    const original = "delegua";
    const criptografado = criptografarEmMeninoDoAcre({}, original, { tema: "runico" });
    const descriptografado = descriptografarDeMeninoDoAcre({}, criptografado, { tema: "runico" });
    expect(descriptografado).toBe(original);
  });

  test("criptografar e descriptografar com tema alquímico", () => {
    const original = "delegua";
    const criptografado = criptografarEmMeninoDoAcre({}, original, { tema: "alquimico" });
    const descriptografado = descriptografarDeMeninoDoAcre({}, criptografado, { tema: "alquimico" });
    expect(descriptografado).toBe(original);
  });

  test("criptografar e descriptografar com tema híbrido", () => {
    const original = "delegua";
    const criptografado = criptografarEmMeninoDoAcre({}, original, { tema: "hibrido" });
    const descriptografado = descriptografarDeMeninoDoAcre({}, criptografado, { tema: "hibrido" });
    expect(descriptografado).toBe(original);
  });

  test("preserva caracteres não mapeados", () => {
    const original = "123 !?";
    const criptografado = criptografarEmMeninoDoAcre({}, original, { tema: "hibrido" });
    expect(criptografado).toBe(original);
  });
});
describe("Menino do Acre como na realização llvm", () => {
  // Referência: o algoritmo de `delegua_cript_menino_do_acre_cif`, que usa só o tema rúnico.
  const cifrarComoLlvm = (texto: string) =>
    [...texto]
      .map((c) => {
        const minusculo = c.length === 1 ? c.toLowerCase() : c;
        return minusculo >= "a" && minusculo <= "z" && minusculo.length === 1
          ? String.fromCodePoint(0x16a0 + minusculo.charCodeAt(0) - 97)
          : c;
      })
      .join("");

  test("usa a–z → U+16A0–U+16B9 por padrão", () => {
    const original = "Busquem conhecimento, 2025!";
    const criptografado = criptografarEmMeninoDoAcre({}, original, null as any);
    expect(criptografado).toBe(cifrarComoLlvm(original));
    expect(criptografarEmMeninoDoAcre({}, "az")).toBe("ᚠᚹ");
    expect(descriptografarDeMeninoDoAcre({}, criptografado, null as any)).toBe("busquem conhecimento, 2025!");
  });
});
