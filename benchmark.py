"""Benchmark partilhado: igual para os três esquemas.

  python3 benchmark.py --esquema ckks
  python3 benchmark.py --esquema bfv --tamanhos 1000 5000 --polys 8192 --reps 3

Acrescenta uma linha por repetição a resultados/benchmark.csv.
"""
import argparse
import csv
import os
import shutil
import tempfile
import time

from comum import (ENC_DATA, ENC_RESULTS, PUBLIC_CTX, SECRET_CTX, carregar_esquema,
                   estatisticas, estatisticas_em_claro, ler_dataset)

p = argparse.ArgumentParser()
p.add_argument("--esquema", required=True, choices=["bfv", "ckks", "bgv"])
p.add_argument("--dados", default="dados/custos.csv")
p.add_argument("--tamanhos", type=int, nargs="+", default=[1000, 5000, 10000, 20000])
p.add_argument("--polys", type=int, nargs="+", default=[8192, 16384])
p.add_argument("--reps", type=int, default=5)
p.add_argument("--csv", default="resultados/benchmark.csv")
a = p.parse_args()

esquema = carregar_esquema(a.esquema)
todos = ler_dataset(a.dados)
COLUNAS = ["esquema", "n_registos", "poly_degree", "rep",
           "t_keygen_s", "t_encrypt_s", "t_analyze_s", "t_decrypt_s",
           "kb_public_ctx", "kb_secret_ctx", "kb_encrypted_data", "kb_encrypted_results",
           "media_real", "media_he", "erro_media",
           "variancia_real", "variancia_he", "erro_rel_variancia"]

os.makedirs(os.path.dirname(a.csv) or ".", exist_ok=True)
novo = not os.path.exists(a.csv)
with open(a.csv, "a", newline="") as f:
    w = csv.DictWriter(f, fieldnames=COLUNAS)
    if novo:
        w.writeheader()
    for poly in a.polys:
        for n in a.tamanhos:
            valores = todos[:n]
            real = estatisticas_em_claro(valores)
            for rep in range(1, a.reps + 1):
                pasta = tempfile.mkdtemp()
                t = {}
                t0 = time.perf_counter(); esquema.keygen(pasta, poly); t["keygen"] = time.perf_counter() - t0
                t0 = time.perf_counter(); esquema.encrypt(valores, pasta); t["encrypt"] = time.perf_counter() - t0
                t0 = time.perf_counter(); esquema.analyze(pasta); t["analyze"] = time.perf_counter() - t0
                t0 = time.perf_counter(); r = esquema.decrypt(pasta); t["decrypt"] = time.perf_counter() - t0
                he = estatisticas(r["n"], r["soma"], r["soma_quadrados"])
                kb = lambda nome: os.path.getsize(os.path.join(pasta, nome)) / 1024
                linha = {
                    "esquema": esquema.NOME, "n_registos": n, "poly_degree": poly, "rep": rep,
                    **{f"t_{k}_s": round(v, 4) for k, v in t.items()},
                    "kb_public_ctx": round(kb(PUBLIC_CTX), 1), "kb_secret_ctx": round(kb(SECRET_CTX), 1),
                    "kb_encrypted_data": round(kb(ENC_DATA), 1), "kb_encrypted_results": round(kb(ENC_RESULTS), 1),
                    "media_real": real["media"], "media_he": he["media"],
                    "erro_media": abs(he["media"] - real["media"]),
                    "variancia_real": real["variancia"], "variancia_he": he["variancia"],
                    "erro_rel_variancia": abs(he["variancia"] - real["variancia"]) / real["variancia"],
                }
                w.writerow(linha); f.flush()
                shutil.rmtree(pasta)
                print(f"{esquema.NOME} N={poly} n={n} rep={rep}: "
                      f"enc={t['encrypt']:.2f}s an={t['analyze']:.2f}s "
                      f"erro_media={linha['erro_media']:.2e}")
