import argparse
import math
from collections import defaultdict
import pulp
from scapy.all import rdpcap, wrpcap, IP, TCP, UDP

# ==============================================================================
# 1. PARÂMETROS DO EXPERIMENTO
# ==============================================================================
INPUT_PCAP = "captura_original.pcap"
OUTPUT_PCAP = "trafego_marcado.pcap"

CAPACIDADE_NOMINAL_MBPS = 100.0  # Capacidade B de cada switch (100%)
DURACAO_PADRAO_SEG = 600         # Duração padrão do experimento (10 minutos), igual ao -t da topologia

# Janela de degradação, como fração da duração (mesma do customs.py)
INICIO_DEGRADACAO_FRAC = 0.5
FIM_DEGRADACAO_FRAC = 0.7

# Valores DSCP (6 bits superiores do byte ToS no cabeçalho IPv4)
# Atenção: No OpenFlow/OVS (nw_tos), o valor é deslocado 2 bits à esquerda:
# DSCP 10 -> ToS = 40 (0x28) | DSCP 20 -> ToS = 80 (0x50)
DSCP_CIMA = 10   # Caminho c = 1 (Switch Superior)
DSCP_BAIXO = 20  # Caminho c = 2 (Switch Inferior)

# Pesos da Função Objetivo: prioriza evitar fila (W1) e penaliza troca de rota (W2)
W1 = 100.0
W2 = 1.0


def obter_fator_capacidade(t: int, duracao: int) -> tuple[float, float]:
    """
    Retorna (alpha_cima, alpha_baixo) para o intervalo de 1 segundo indexado por t.
    Mapeamento temporal sincronizado com o início do tcpreplay (rel_t = 0.0s),
    com duracao = 600:
      - t in [1, 300]   -> 0 min <= rel_t < 5 min  (100% / 100%)
      - t in [301, 420] -> 5 min <= rel_t < 7 min  (30%  / 90%)
      - t in [421, 600] -> 7 min <= rel_t <= 10 min (100% / 100%)
    """
    inicio = int(duracao * INICIO_DEGRADACAO_FRAC)
    fim = int(duracao * FIM_DEGRADACAO_FRAC)
    if inicio < t <= fim:
        return 0.30, 0.90
    return 1.00, 1.00


def extrair_5_tupla(pkt) -> tuple:
    """Identifica o fluxo k pela 5-tupla (IP_src, IP_dst, Port_src, Port_dst, Proto)."""
    ip = pkt[IP]
    proto = ip.proto
    sport, dport = 0, 0

    if pkt.haslayer(TCP):
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport

    return (ip.src, ip.dst, sport, dport, proto)


# ==============================================================================
# 2. LEITURA DO .PCAP E EXTRAÇÃO DA MATRIZ DE DEMANDA d_{k,t}
# ==============================================================================
def carregar_demandas(pcap_path: str, duracao: int):
    pacotes = rdpcap(pcap_path)
    if not pacotes:
        raise ValueError(f"O arquivo {pcap_path} está vazio.")

    t0 = float(pacotes[0].time)
    bytes_por_fluxo_t = defaultdict(int)
    fluxos_unicos = set()
    max_t = duracao

    for pkt in pacotes:
        if not pkt.haslayer(IP):
            continue

        rel_t = max(0.0, float(pkt.time) - t0)
        t = int(math.floor(rel_t)) + 1
        max_t = max(max_t, t)

        fluxo = extrair_5_tupla(pkt)
        fluxos_unicos.add(fluxo)
        # Usa len(pkt) para contabilizar o tamanho total do quadro na taxa do enlace
        bytes_por_fluxo_t[(fluxo, t)] += len(pkt)

    lista_fluxos = sorted(list(fluxos_unicos))
    T = list(range(1, max_t + 1))

    # Converte bytes em cada janela de 1s para Mbps: (bytes * 8) / 10^6
    demanda_mbps = {}
    for k_idx, fluxo in enumerate(lista_fluxos):
        for t in T:
            bits = bytes_por_fluxo_t[(fluxo, t)] * 8.0
            demanda_mbps[(k_idx, t)] = bits / 1_000_000.0

    return pacotes, t0, lista_fluxos, T, demanda_mbps


# ==============================================================================
# 3. MODELAGEM E RESOLUÇÃO DO MCFP INTEIRO (MILP) VIA PULP
# ==============================================================================
def resolver_mcfp(lista_fluxos: list, T: list[int], demanda_mbps: dict, duracao: int):
    K = list(range(len(lista_fluxos)))
    C = [1, 2]  # 1: Switch de Cima, 2: Switch de Baixo

    # Calcula capacidades efetivas C_{c,t} = alpha_{c,t} * B
    cap_efetiva = {}
    for t in T:
        alpha_cima, alpha_baixo = obter_fator_capacidade(t, duracao)
        cap_efetiva[(1, t)] = alpha_cima * CAPACIDADE_NOMINAL_MBPS
        cap_efetiva[(2, t)] = alpha_baixo * CAPACIDADE_NOMINAL_MBPS

    # Inicializa o problema de minimização
    modelo = pulp.LpProblem("MCFP_Otimizacao_Rede_Diamante", pulp.LpMinimize)

    # Variáveis de decisão
    x = modelo.add_variable_dicts(
        "x", [(k, c, t) for k in K for c in C for t in T], cat=pulp.LpBinary
    )
    U_max = modelo.add_variable("U_max", lowBound=0.0, cat=pulp.LpContinuous)
    z = modelo.add_variable_dicts(
        "z", [(k, t) for k in K for t in T[:-1]], lowBound=0.0, cat=pulp.LpContinuous
    )

    # Função Objetivo: min W1 * U_max + W2 * sum(z_{k,t})
    modelo += (
        W1 * U_max + W2 * pulp.lpSum(z[(k, t)] for k in K for t in T[:-1]),
        "Funcao_Objetivo_Latencia_Jitter",
    )

    # Restrição 1: Conservação e unicidade de caminho por fluxo
    for k in K:
        for t in T:
            modelo += (
                x[(k, 1, t)] + x[(k, 2, t)] == 1,
                f"Conservacao_Fluxo_{k}_t{t}",
            )

    # Restrição 2: Capacidade dinâmica e definição de U_max
    for c in C:
        for t in T:
            modelo += (
                pulp.lpSum(demanda_mbps[(k, t)] * x[(k, c, t)] for k in K)
                <= cap_efetiva[(c, t)] * U_max,
                f"Capacidade_Switch_{c}_t{t}",
            )

    # Restrição 3: Linearização da penalidade de troca de rota (|x_{k,1,t+1} - x_{k,1,t}|)
    for k in K:
        for idx in range(len(T) - 1):
            t = T[idx]
            t_prox = T[idx + 1]
            modelo += (
                z[(k, t)] >= x[(k, 1, t_prox)] - x[(k, 1, t)],
                f"Jitter_Pos_{k}_t{t}",
            )
            modelo += (
                z[(k, t)] >= x[(k, 1, t)] - x[(k, 1, t_prox)],
                f"Jitter_Neg_{k}_t{t}",
            )

    # Resolve com o HiGHS (pacote highspy; o PuLP 4 não traz mais o CBC embutido)
    status = modelo.solve(pulp.HiGHS(msg=False)).status
    print(f"Status do Solver MILP: {status.name}")
    if status != pulp.LpSolveStatus.Optimal:
        raise RuntimeError(f"O solver não encontrou solução ótima ({status.name}).")
    u_val = pulp.value(U_max)
    print(f"Utilização Máxima (U_max): {u_val * 100:.2f}%")
    if u_val > 1.0:
        print("AVISO: A demanda excedeu 100% da capacidade combinada em algum instante.")

    # Monta tabela de roteamento {(fluxo_5_tupla, t): caminho (1 ou 2)}
    tabela_rotas = {}
    for k_idx, fluxo in enumerate(lista_fluxos):
        for t in T:
            escolha_cima = pulp.value(x[(k_idx, 1, t)])
            tabela_rotas[(fluxo, t)] = 1 if (escolha_cima is not None and escolha_cima > 0.5) else 2

    # Exibe relatório resumido por segundo
    print("\n--- Resumo da Alocação por Intervalo de Tempo ---")
    print(f"{'t (s)':<6} | {'Cap Cima/Baixo':<16} | {'Carga Cima':<12} | {'Carga Baixo':<12} | {'Trocas'}")
    print("-" * 68)
    for idx, t in enumerate(T):
        carga_cima = sum(
            demanda_mbps[(k, t)] for k in K if pulp.value(x[(k, 1, t)]) > 0.5
        )
        carga_baixo = sum(
            demanda_mbps[(k, t)] for k in K if pulp.value(x[(k, 2, t)]) > 0.5
        )
        trocas = (
            int(round(sum(pulp.value(z[(k, t)]) for k in K)))
            if idx < len(T) - 1
            else 0
        )
        caps = f"{cap_efetiva[(1, t)]:.0f}/{cap_efetiva[(2, t)]:.0f} Mbps"
        print(
            f"{t:<6} | {caps:<16} | {carga_cima:>8.2f} Mbps | {carga_baixo:>8.2f} Mbps | {trocas}"
        )

    return tabela_rotas


# ==============================================================================
# 4. REESCRITA DO .PCAP COM MARCAÇÃO DSCP PARA TCPREPLAY
# ==============================================================================
def gerar_pcap_marcado(pacotes, t0: float, tabela_rotas: dict, output_path: str):
    pacotes_saida = []

    for pkt in pacotes:
        pkt_mod = pkt.copy()
        if pkt_mod.haslayer(IP):
            rel_t = max(0.0, float(pkt_mod.time) - t0)
            t = int(math.floor(rel_t)) + 1
            fluxo = extrair_5_tupla(pkt_mod)

            caminho = tabela_rotas.get((fluxo, t), 2)
            dscp = DSCP_CIMA if caminho == 1 else DSCP_BAIXO

            # Preserva os 2 bits menos significativos (ECN) e grava o DSCP nos 6 bits superiores
            ecn = pkt_mod[IP].tos & 0x03
            pkt_mod[IP].tos = (dscp << 2) | ecn

            # Remove o checksum IPv4 antigo para que o Scapy o recalcule automaticamente
            del pkt_mod[IP].chksum

        pacotes_saida.append(pkt_mod)

    wrpcap(output_path, pacotes_saida)
    print(f"\nArquivo marcado salvo com sucesso em: {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Otimiza as rotas por fluxo e marca o pcap com DSCP")
    parser.add_argument("-t", "--duracao", type=int, default=DURACAO_PADRAO_SEG,
                        help="Duração do experimento em segundos (mesmo -t da topologia)")
    parser.add_argument("-i", "--input", default=INPUT_PCAP, help="pcap capturado")
    parser.add_argument("-o", "--output", default=OUTPUT_PCAP, help="pcap marcado de saída")
    args = parser.parse_args()

    pacotes, t0, fluxos, T, demandas = carregar_demandas(args.input, args.duracao)
    print(f"Total de pacotes lidos: {len(pacotes)} | Fluxos distintos (K): {len(fluxos)}")
    if len(T) > args.duracao + 1:
        print(f"AVISO: a captura tem {len(T)} s, mais que a duração informada ({args.duracao} s).")
    rotas = resolver_mcfp(fluxos, T, demandas, args.duracao)
    gerar_pcap_marcado(pacotes, t0, rotas, args.output)
