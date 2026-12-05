"""Data Analyzer (Seguradora): calcula sobre os dados cifrados sem a chave secreta.

  python3 data_analyzer.py --esquema ckks --pasta demo
"""
import argparse

from comum import carregar_esquema

p = argparse.ArgumentParser()
p.add_argument("--esquema", required=True, choices=["bfv", "ckks", "bgv"])
p.add_argument("--pasta", default="demo")
a = p.parse_args()

carregar_esquema(a.esquema).analyze(a.pasta)
print(f"[{a.esquema}] soma e soma dos quadrados calculadas -> {a.pasta}/encrypted_results")
