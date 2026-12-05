"""Especificação comum aos três esquemas (BFV, CKKS, BGV).

Cada módulo em schemes/ expõe exatamente a mesma interface:

    NOME:"bfv" | "ckks" | "bgv"
    keygen(pasta, poly_degree): cria secret_context e public_context
    encrypt(valores, pasta): Data Holder cifra e grava encrypted_data
    analyze(pasta): Data Analyzer calcula e grava encrypted_results
    decrypt(pasta): Data Holder decifra; devolve {"n", "soma", "soma_quadrados"}

O Data Analyzer só lê public_context e encrypted_data (nunca a chave secreta).
"""
import csv
import os
import pickle

# Nomes dos ficheiros trocados entre Data Holder e Data Analyzer
SECRET_CTX = "secret_context"        # fica só no Data Holder
PUBLIC_CTX = "public_context"        # vai para o Analyzer (chave pública + relin + Galois)
ENC_DATA = "encrypted_data"          # Holder: Analyzer
ENC_RESULTS = "encrypted_results"    # Analyzer: Holder
PARAMS = "parametros.json"           # esquema e poly_degree (público)

COLUNA = "custo_euros"               # inteiros entre 1 e 10000
VALOR_MAX = 10000


def caminho(pasta, nome):
    return os.path.join(pasta, nome)


def gravar_bytes(pasta, nome, dados):
    os.makedirs(pasta, exist_ok=True)
    with open(caminho(pasta, nome), "wb") as f:
        f.write(dados)


def ler_bytes(pasta, nome):
    with open(caminho(pasta, nome), "rb") as f:
        return f.read()


def gravar_obj(pasta, nome, obj):
    """encrypted_data e encrypted_results: pickle de um dicionário com bytes."""
    gravar_bytes(pasta, nome, pickle.dumps(obj))


def ler_obj(pasta, nome):
    return pickle.loads(ler_bytes(pasta, nome))


def gravar_params(pasta, esquema, poly_degree):
    import json
    gravar_bytes(pasta, PARAMS, json.dumps({"esquema": esquema, "poly_degree": poly_degree}).encode())


def ler_params(pasta):
    import json
    return json.loads(ler_bytes(pasta, PARAMS))


def blocos(valores, tamanho):
    """Divide a lista em blocos de 'tamanho' (número de slots do esquema)."""
    return [valores[i:i + tamanho] for i in range(0, len(valores), tamanho)]


def ler_dataset(ficheiro, limite=None):
    with open(ficheiro, newline="") as f:
        valores = [int(l[COLUNA]) for l in csv.DictReader(f)]
    return valores[:limite] if limite else valores


def estatisticas(n, soma, soma_quadrados):
    media = soma / n
    variancia = soma_quadrados / n - media ** 2
    return {"n": n, "soma": soma, "media": media, "variancia": variancia}

def resultado_final(r):
    """Usa a média/variância cifradas se o esquema as calculou (CKKS);
    caso contrário calcula-as em claro depois de decifrar (BFV, BGV)."""
    if "media" in r and "variancia" in r:
        return {"n": r["n"], "soma": r["soma"], "media": r["media"], "variancia": r["variancia"]}
    return estatisticas(r["n"], r["soma"], r["soma_quadrados"])

def estatisticas_em_claro(valores):
    n = len(valores)
    return estatisticas(n, float(sum(valores)), float(sum(v * v for v in valores)))


def carregar_esquema(nome):
    import importlib
    return importlib.import_module(f"schemes.{nome}")
