"""Data Holder (Hospital): gera chaves, cifra o dataset e decifra os resultados.

  python3 data_holder.py keygen  --esquema ckks --pasta demo
  python3 data_holder.py encrypt --esquema ckks --pasta demo --dados dados/custos.csv
  python3 data_holder.py decrypt --esquema ckks --pasta demo
"""
import argparse

from comum import carregar_esquema, estatisticas, ler_dataset

p = argparse.ArgumentParser()
p.add_argument("acao", choices=["keygen", "encrypt", "decrypt"])
p.add_argument("--esquema", required=True, choices=["bfv", "ckks", "bgv"])
p.add_argument("--pasta", default="demo")
p.add_argument("--dados", default="dados/custos.csv")
p.add_argument("--n", type=int, default=None, help="usar só os primeiros n registos")
p.add_argument("--poly", type=int, default=8192)
a = p.parse_args()
esquema = carregar_esquema(a.esquema)

if a.acao == "keygen":
    esquema.keygen(a.pasta, a.poly)
    print(f"[{a.esquema}] chaves geradas em {a.pasta}/ (secret_context fica no Holder)")
elif a.acao == "encrypt":
    valores = ler_dataset(a.dados, a.n)
    esquema.encrypt(valores, a.pasta)
    print(f"[{a.esquema}] {len(valores)} registos cifrados -> {a.pasta}/encrypted_data")
else:
    r = esquema.decrypt(a.pasta)
    e = estatisticas(r["n"], r["soma"], r["soma_quadrados"])
    print(f"[{a.esquema}] n={e['n']}  soma={e['soma']:.2f}  média={e['media']:.4f}  variância={e['variancia']:.4f}")
