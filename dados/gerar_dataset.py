"""Dataset sintético provisório: custos de tratamentos hospitalares (euros, inteiros 1..10000).
Substituir pelo dataset do Integrante 1 mantendo o mesmo formato (coluna custo_euros)."""
import csv
import random
import sys

n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
random.seed(2026)
with open("dados/custos.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["custo_euros"])
    for _ in range(n):
        w.writerow([min(10000, max(1, int(random.lognormvariate(7, 0.9))))])
print(f"dados/custos.csv: {n} registos")
