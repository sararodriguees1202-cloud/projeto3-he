"""BFV com TenSEAL.

O BFV trabalha com aritmética inteira exata módulo plain_modulus (t).
Não suporta divisão no domínio cifrado, pelo que o Data Analyzer calcula
homomorficamente a soma e a soma dos quadrados, e o Data Holder calcula
a média e a variância em claro depois de decifrar (via comum.resultado_final).
"""

import tenseal as ts
from comum import (ENC_DATA, ENC_RESULTS, PUBLIC_CTX, SECRET_CTX,
                   blocos, gravar_bytes, gravar_obj, gravar_params, ler_bytes,
                   ler_obj, ler_params)

NOME = "bfv"
# Primo de 43 bits congruente com 1 mod (2 * 16384):
# - Permite SIMD batching tanto para N = 8192 como para N = 16384.
# - Suporta inteiros com sinal até t/2 (~4.4e12), evitando overflow modular
#   na soma dos quadrados mesmo no pior caso (20000 * 10000^2 = 2e12).
PLAIN_MODULUS = 8796093349889

def keygen(pasta, poly_degree=8192):
    # Omitindo coeff_mod_bit_sizes, o Microsoft SEAL escolhe automaticamente
    # o módulo de coeficientes padrão com segurança de 128 bits para poly_degree.
    ctx = ts.context(
        ts.SCHEME_TYPE.BFV,
        poly_modulus_degree=poly_degree,
        plain_modulus=PLAIN_MODULUS,
    )
    ctx.generate_galois_keys()   # rotações entre slots, necessárias para .sum()
    ctx.generate_relin_keys()    # relinearização após multiplicação ct * ct
    gravar_bytes(pasta, SECRET_CTX, ctx.serialize(save_secret_key=True))
    gravar_bytes(pasta, PUBLIC_CTX, ctx.serialize(save_secret_key=False))
    gravar_params(pasta, NOME, poly_degree)


def _contexto(pasta, nome):
    return ts.context_from(ler_bytes(pasta, nome))


def encrypt(valores, pasta):
    """Data Holder: cifra o dataset em blocos de N/2 inteiros."""
    ctx = _contexto(pasta, SECRET_CTX)
    slots = ler_params(pasta)["poly_degree"] // 2   # limite de rotações do .sum() em BFV
    cifrados = [ts.bfv_vector(ctx, bloco).serialize()
                for bloco in blocos(valores, slots)]
    gravar_obj(pasta, ENC_DATA, {"esquema": NOME, "n": len(valores), "blocos": cifrados})


def analyze(pasta):
    """Data Analyzer: só usa o contexto público. Calcula soma e soma dos quadrados."""
    ctx = _contexto(pasta, PUBLIC_CTX)
    dados = ler_obj(pasta, ENC_DATA)
    soma = soma_q = None
    for b in dados["blocos"]:
        v = ts.bfv_vector_from(ctx, b)
        s = v.sum()                  # soma homomórfica (rotações + adições)
        q = (v * v).sum()            # multiplicação ct * ct, relinearização e soma
        soma = s if soma is None else soma + s
        soma_q = q if soma_q is None else soma_q + q
    gravar_obj(pasta, ENC_RESULTS, {
        "esquema": NOME,
        "n": dados["n"],
        "soma": soma.serialize(),
        "soma_quadrados": soma_q.serialize(),
    })


def decrypt(pasta):
    """Data Holder: decifra soma e soma dos quadrados exatas.
    A média e a variância são calculadas depois em claro por comum.resultado_final().
    """
    ctx = _contexto(pasta, SECRET_CTX)
    r = ler_obj(pasta, ENC_RESULTS)
    dec = lambda chave: ts.bfv_vector_from(ctx, r[chave]).decrypt()[0]
    return {
        "n": r["n"],
        "soma": int(dec("soma")),
        "soma_quadrados": int(dec("soma_quadrados")),
    }