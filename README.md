# Projeto 3 – Encriptação Homomórfica

Neste projeto comparam-se três esquemas de encriptação homomórfica: BFV, CKKS e BGV. O cenário é um Hospital (Data Holder) que cifra os custos dos tratamentos e os envia a uma Seguradora (Data Analyzer). A Seguradora calcula estatísticas sobre os dados cifrados sem nunca ter acesso à chave secreta, e o Hospital decifra o resultado.

## O que foi feito

- Interface comum aos três esquemas: cada esquema é um módulo em `schemes/` com as funções `keygen`, `encrypt`, `analyze` e `decrypt`, e os programas `data_holder.py` e `data_analyzer.py` funcionam com qualquer um deles.
- Esquema CKKS com TenSEAL (`schemes/ckks.py`): a Seguradora calcula a soma, a soma dos quadrados, a média e a variância sobre os dados cifrados e o Hospital só decifra.
- Esquema BFV com TenSEAL (`schemes/bfv.py`): a Seguradora calcula a soma e a soma dos quadrados sobre os dados cifrados, e o Hospital calcula a média e a variância depois de decifrar.
- Esquema BGV com Pyfhel (`schemes/bgv.py`): tal como no BFV, a Seguradora calcula a soma e a soma dos quadrados, e o Hospital calcula a média e a variância depois de decifrar.
- Separação das chaves: a chave secreta fica só no Hospital (`secret_context`) e a Seguradora recebe apenas o contexto público (`public_context`).
- Benchmark igual para os três esquemas (`benchmark.py`), que mede os tempos de cada fase, o tamanho dos ficheiros e o erro em relação aos valores reais.
- Dataset sintético hospitalar (`dados/custos.csv`), com 20000 registos gerados por `dados/gerar_dataset.py`; as análises homomórficas usam a coluna `custo_euros`.

## Instalação

```
cd ~/proj3
python3 -m venv venv
source venv/bin/activate
pip install tenseal Pyfhel
```

## Dataset

```
python3 dados/gerar_dataset.py
```

## Demo

```
python3 data_holder.py keygen --esquema ckks
python3 data_holder.py encrypt --esquema ckks
python3 data_analyzer.py --esquema ckks
python3 data_holder.py decrypt --esquema ckks
```

O `keygen` cria as chaves, o `encrypt` cifra o dataset, o `data_analyzer.py` faz os cálculos sobre os dados cifrados e o `decrypt` mostra o total, a média e a variância. Para os outros esquemas, troca `ckks` por `bfv` ou `bgv`. Os ficheiros ficam na pasta `demo/`; a chave secreta não é enviada para o repositório.

## Benchmark

```
for e in ckks bfv bgv; do python3 benchmark.py --esquema $e --reps 3; done
```

Corre os parâmetros N = 8192 e N = 16384 com 1000, 5000, 10000 e 20000 registos, para os três esquemas, e guarda os resultados em `resultados/benchmark.csv`. Os resultados usados no relatório estão em `resultados/benchmark_dinis.csv`.