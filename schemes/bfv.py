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
PLAIN_MODULUS_BITS = 45
# Primo de 45 bits congruente com 1 mod (2 * N):
# - Permite SIMD batching tanto para N = 8192 como para N = 16384.
def _eh_primo(n):
    """Teste de Miller-Rabin determinístico para inteiros < 2^64."""
    if n < 2 or n % 2 == 0:
        return n == 2
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def _plain_modulus(poly_degree, bits=PLAIN_MODULUS_BITS):
    """Calcula automaticamente um primo de 'bits' bits tal que t ≡ 1 (mod 2*N)."""
    passo = 2 * poly_degree
    t = (1 << (bits - 1)) + 1  # 2^(bits-1) + 1 é sempre ≡ 1 (mod 2*N) para N potência de 2
    while t < (1 << bits):
        if _eh_primo(t):
            return t
        t += passo
    raise ValueError(f"Não foi encontrado primo de {bits} bits para N={poly_degree}")

def keygen(pasta, poly_degree=8192):
    # Omitindo coeff_mod_bit_sizes, o Microsoft SEAL escolhe automaticamente
    # o módulo de coeficientes padrão com segurança de 128 bits para poly_degree.
    ctx = ts.context(
        ts.SCHEME_TYPE.BFV,
        poly_modulus_degree=poly_degree,
        plain_modulus=_plain_modulus(poly_degree),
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