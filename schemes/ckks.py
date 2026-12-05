"""CKKS com TenSEAL

O CKKS trabalha com números reais aproximados. Cada valor é normalizado
(dividido por VALOR_MAX) antes de cifrar, para que a soma dos quadrados
caiba na margem de precisão depois do rescale; o Data Holder desfaz a
normalização depois de decifrar.
"""
import tenseal as ts

from comum import (ENC_DATA, ENC_RESULTS, PUBLIC_CTX, SECRET_CTX, VALOR_MAX,
                   blocos, gravar_bytes, gravar_obj, gravar_params, ler_bytes,
                   ler_obj, ler_params)

NOME = "ckks"

# poly_modulus_degree: cadeia de módulos (bits). Cada multiplicação gasta um primo de 40 bits (rescale)
# 60 nas pontas para precisão e decifragem.

PARAMETROS = {
    8192: [60, 40, 40, 60],
    16384: [60, 40, 40, 40, 40, 60],
}
ESCALA = 2 ** 40


def keygen(pasta, poly_degree=8192):
    ctx = ts.context(ts.SCHEME_TYPE.CKKS, poly_modulus_degree=poly_degree,
                     coeff_mod_bit_sizes=PARAMETROS[poly_degree])
    ctx.global_scale = ESCALA
    ctx.generate_galois_keys()   # rotações, necessárias para .sum()
    ctx.generate_relin_keys()    # relinearização após ct * ct
    gravar_bytes(pasta, SECRET_CTX, ctx.serialize(save_secret_key=True))
    gravar_bytes(pasta, PUBLIC_CTX, ctx.serialize(save_secret_key=False))
    gravar_params(pasta, NOME, poly_degree)


def _contexto(pasta, nome):
    return ts.context_from(ler_bytes(pasta, nome))


def encrypt(valores, pasta):
    """Data Holder: cifra o dataset em blocos de N/2 valores."""
    ctx = _contexto(pasta, SECRET_CTX)
    slots = ler_params(pasta)["poly_degree"] // 2   # N/2 slots por criptograma
    cifrados = [ts.ckks_vector(ctx, [v / VALOR_MAX for v in bloco]).serialize()
                for bloco in blocos(valores, slots)]
    gravar_obj(pasta, ENC_DATA, {"esquema": NOME, "n": len(valores), "blocos": cifrados})


def analyze(pasta):
    """Data Analyzer: só usa o contexto público. Calcula soma e soma dos quadrados."""
    ctx = _contexto(pasta, PUBLIC_CTX)
    dados = ler_obj(pasta, ENC_DATA)
    soma = soma_q = None
    for b in dados["blocos"]:
        v = ts.ckks_vector_from(ctx, b)
        s = v.sum()                  # soma homomórfica (rotações + adições)
        q = v.square().sum()         # multiplicação ct*ct, relinearização e rescale
        soma = s if soma is None else soma + s
        soma_q = q if soma_q is None else soma_q + q
        n = dados["n"]
    media = soma * (1 / n)                    # média cifrada (gasta 1 nível)
    media_q = soma_q * (1 / n)                # E[x²] cifrado
    variancia = media_q - media * media       # E[x²] - média² (gasta mais 1 nível)
    gravar_obj(pasta, ENC_RESULTS, {"esquema": NOME, "n": n,
                                     "soma": soma.serialize(),
                                     "soma_quadrados": soma_q.serialize(),
                                     "media": media.serialize(),
                                     "variancia": variancia.serialize()})


def decrypt(pasta):
    """Data Holder: decifra e desfaz a normalização."""
    ctx = _contexto(pasta, SECRET_CTX)
    r = ler_obj(pasta, ENC_RESULTS)
    dec = lambda chave: ts.ckks_vector_from(ctx, r[chave]).decrypt()[0]
    return {"n": r["n"],
            "soma": dec("soma") * VALOR_MAX,
            "soma_quadrados": dec("soma_quadrados") * VALOR_MAX ** 2,
            "media": dec("media") * VALOR_MAX,                 # já calculada cifrada
            "variancia": dec("variancia") * VALOR_MAX ** 2}    # já calculada cifrada