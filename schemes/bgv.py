"""BGV com Pyfhel.

O BGV trabalha, tal como o BFV, com aritmética inteira exata módulo
plain_modulus (t) e não suporta divisão no domínio cifrado. O Data Analyzer
calcula homomorficamente a soma e a soma dos quadrados, e o Data Holder
calcula a média e a variância em claro depois de decifrar (via
comum.resultado_final).

Segue exatamente a mesma interface e o mesmo fluxo que o BFV e o CKKS:
dados divididos em blocos de N/2 valores, soma e soma dos quadrados de cada
bloco (por rotações e adições) e acumulação dos resultados de todos os blocos.
"""
import numpy as np
from Pyfhel import Pyfhel, PyCtxt

from comum import (ENC_DATA, ENC_RESULTS, PUBLIC_CTX, SECRET_CTX,
                   blocos, gravar_obj, gravar_params, ler_obj, ler_params)

NOME = "bgv"
PLAIN_MODULUS_BITS = 45   # t primo de 45 bits com t = 1 (mod 2N): batching e sem overflow
SEGURANCA = 128           # bits de segurança; o módulo de coeficientes é escolhido
                          # pelo Microsoft SEAL (via Pyfhel) para esse nível


def keygen(pasta, poly_degree=8192):
    HE = Pyfhel()
    # Com t=0, o Pyfhel procura um primo de t_bits bits compatível com batching.
    HE.contextGen(scheme="BGV", n=poly_degree, t_bits=PLAIN_MODULUS_BITS, sec=SEGURANCA)
    HE.keyGen()          # chaves pública e secreta
    HE.relinKeyGen()     # relinearização após ct * ct
    HE.rotateKeyGen()    # chaves de Galois: rotações dos slots, para somar os custos
    contexto = HE.to_bytes_context()
    chave_publica = HE.to_bytes_public_key()
    # O Hospital guarda tudo, incluindo a chave secreta.
    gravar_obj(pasta, SECRET_CTX, {"context": contexto,
                                   "public_key": chave_publica,
                                   "secret_key": HE.to_bytes_secret_key()})
    # A Seguradora recebe apenas o contexto, a chave pública, a de relinearização
    # e as de Galois. Não tem a chave secreta.
    gravar_obj(pasta, PUBLIC_CTX, {"context": contexto,
                                   "public_key": chave_publica,
                                   "relin_key": HE.to_bytes_relin_key(),
                                   "rotate_key": HE.to_bytes_rotate_key()})
    gravar_params(pasta, NOME, poly_degree)


def _carregar(pasta, nome):
    """Reconstrói um objeto Pyfhel com as chaves guardadas no ficheiro 'nome'."""
    partes = ler_obj(pasta, nome)
    HE = Pyfhel()
    HE.from_bytes_context(partes["context"])
    HE.from_bytes_public_key(partes["public_key"])
    if "secret_key" in partes:
        HE.from_bytes_secret_key(partes["secret_key"])
    if "relin_key" in partes:
        HE.from_bytes_relin_key(partes["relin_key"])
    if "rotate_key" in partes:
        HE.from_bytes_rotate_key(partes["rotate_key"])
    return HE


def encrypt(valores, pasta):
    """Data Holder: cifra o dataset em blocos de N/2 inteiros."""
    HE = _carregar(pasta, SECRET_CTX)
    slots = ler_params(pasta)["poly_degree"] // 2   # N/2 valores por criptograma
    cifrados = [HE.encryptBGV(np.array(bloco, dtype=np.int64)).to_bytes()
                for bloco in blocos(valores, slots)]
    gravar_obj(pasta, ENC_DATA, {"esquema": NOME, "n": len(valores), "blocos": cifrados})


def _soma_slots(HE, ct, slots):
    """Soma os 'slots' primeiros valores de ct (log2(slots) rotações e adições).
    O resultado fica no primeiro slot."""
    return HE.cumul_add(ct, in_new_ctxt=True, n_elements=slots)


def analyze(pasta):
    """Data Analyzer: só usa o contexto público. Calcula soma e soma dos quadrados."""
    HE = _carregar(pasta, PUBLIC_CTX)
    slots = ler_params(pasta)["poly_degree"] // 2
    dados = ler_obj(pasta, ENC_DATA)
    soma = soma_q = None
    for b in dados["blocos"]:
        v = PyCtxt(pyfhel=HE, bytestring=b)
        s = _soma_slots(HE, v, slots)       # soma homomórfica (rotações + adições)
        q = v * v                           # multiplicação ct * ct
        HE.relinearize(q)                   # volta a 2 componentes
        q = _soma_slots(HE, q, slots)       # soma dos quadrados do bloco
        soma = s if soma is None else soma + s
        soma_q = q if soma_q is None else soma_q + q
    gravar_obj(pasta, ENC_RESULTS, {
        "esquema": NOME,
        "n": dados["n"],
        "soma": soma.to_bytes(),
        "soma_quadrados": soma_q.to_bytes(),
    })


def decrypt(pasta):
    """Data Holder: decifra soma e soma dos quadrados exatas.
    A média e a variância são calculadas depois em claro por comum.resultado_final().
    """
    HE = _carregar(pasta, SECRET_CTX)
    r = ler_obj(pasta, ENC_RESULTS)
    dec = lambda chave: int(HE.decryptBGV(PyCtxt(pyfhel=HE, bytestring=r[chave]))[0])
    return {
        "n": r["n"],
        "soma": dec("soma"),
        "soma_quadrados": dec("soma_quadrados"),
    }
