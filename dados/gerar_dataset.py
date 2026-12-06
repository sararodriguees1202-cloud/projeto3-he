"""Dataset sintético  hospitalar: com dados clínicos e custos de tratamentos (euros, inteiros 1..10000).
Simula a base de dados interna de um Hospital, contendo dados
pessoais e clínicos sensíveis (n_utente, nif, especialidade, tipo_tratamento)
e o custo do tratamento (custo_euros) e o valor comparticipado pela seguradora. Todos os dados são 100% sintéticos.

Os resultados de analise será simulada para a coluna 'custo_euros' (inteiros 1..10000).
"""
import csv
from datetime import date, timedelta
import random
import sys

# Categorias :
# (tipo_tratamento, especialidades, peso, custo_min, custo_max, cob_min, cob_max)
CATEGORIAS = [
    ("Consulta", ["Medicina Geral", "Pediatria", "Dermatologia", "Oftalmologia"], 0.35, 35, 250, 0.50, 0.80),
    ("Exame Diagnostico", ["Radiologia", "Cardiologia", "Neurologia", "Analises Clinicas"], 0.25, 60, 950, 0.60, 0.85),
    ("Urgencia", ["Urgencia Geral", "Urgencia Pediatrica", "Ortopedia"], 0.20, 120, 1800, 0.65, 0.90),
    ("Internamento", ["Medicina Interna", "Cardiologia", "Pneumologia", "Ortopedia"], 0.12, 900, 5500, 0.70, 0.90),
    ("Cirurgia", ["Cirurgia Geral", "Ortopedia", "Oncologia", "Neurocirurgia"], 0.08, 2200, 10000, 0.75, 0.95),
]

DATA_INICIO = date(2025, 1, 1)#data fixa para garantir reprodutibilidade entre maquinas
DIAS_ANO = 365
random.seed(2026)

n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
pesos = [c[2] for c in CATEGORIAS]

with open("dados/custos.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow([
        "id_registo", "data", "n_utente", "nif",
        "especialidade", "tipo_tratamento",
        "custo_euros", "valor_seguradora_euros",
    ])
    for i in range(1, n + 1):
        tipo, esps, _, c_min, c_max, cob_min, cob_max = random.choices(CATEGORIAS, weights=pesos, k=1)[0]
        especialidade = random.choice(esps)
        data_proc = (DATA_INICIO + timedelta(days=random.randint(0, DIAS_ANO - 1))).isoformat()
        # N. de Utente SNS e NIF ficticios de 9 digitos
        n_utente = random.randint(100000000, 999999999)
        nif = random.randint(200000000, 299999999)
        # Custo total de acordo com a categoria
        moda = c_min + 0.25 * (c_max - c_min)
        custo = min(10000, max(1, int(round(random.triangular(c_min, c_max, moda)))))
        # Valor coberto pela seguradora
        taxa_cob = random.uniform(cob_min, cob_max)
        valor_seguradora = min(custo, max(1, int(round(custo * taxa_cob))))
        w.writerow([i, data_proc, n_utente, nif, especialidade, tipo, custo, valor_seguradora])

print(f"dados/custos.csv: {n} registos hospitalares gerados")