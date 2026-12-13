import argparse
import struct
from collections import defaultdict
import pulp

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


# O pcap é lido em fluxo (sem rdpcap): com milhões de pacotes, os objetos do Scapy
# não cabem na RAM. Os cabeçalhos são decodificados direto dos bytes.
ETH_IPV4 = 0x0800
ETH_VLAN = (0x8100, 0x88A8)
PROTO_TCP, PROTO_UDP = 6, 17


def ler_pcap(pcap_path: str):
    """
    Gera (cabecalho_registro, dados, ts) para cada pacote de um pcap clássico.
    Também devolve, na primeira iteração, o cabeçalho global do arquivo.
    """
    with open(pcap_path, "rb") as f:
        cab_global = f.read(24)
        if len(cab_global) < 24:
            raise ValueError(f"O arquivo {pcap_path} está vazio.")
        magic = cab_global[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError(f"{pcap_path} não é um pcap clássico (pcapng não é suportado).")
        divisor = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
        fmt_reg = struct.Struct(endian + "IIII")

        yield cab_global
        while True:
            cab_reg = f.read(16)
            if len(cab_reg) < 16:
                return
            ts_sec, ts_frac, caplen, _ = fmt_reg.unpack(cab_reg)
            dados = f.read(caplen)
            if len(dados) < caplen:
                return  # registro truncado no fim do arquivo
            yield cab_reg, dados, ts_sec + ts_frac / divisor


def offset_ipv4(dados: bytes):
    """Retorna o offset do cabeçalho IPv4 no quadro Ethernet, ou None se não for IPv4."""
    off = 12
    if len(dados) < off + 2:
        return None
    eth_type = int.from_bytes(dados[off:off + 2], "big")
    while eth_type in ETH_VLAN and len(dados) >= off + 6:
        off += 4
        eth_type = int.from_bytes(dados[off:off + 2], "big")
    off += 2
    if eth_type != ETH_IPV4 or len(dados) < off + 20:
        return None
    return off


def extrair_5_tupla(dados: bytes, ip_off: int) -> tuple:
    """Identifica o fluxo k pela 5-tupla (IP_src, IP_dst, Port_src, Port_dst, Proto)."""
    ihl = (dados[ip_off] & 0x0F) * 4
    proto = dados[ip_off + 9]
    src = dados[ip_off + 12:ip_off + 16]
    dst = dados[ip_off + 16:ip_off + 20]
    sport, dport = 0, 0

    # Só o primeiro fragmento carrega as portas
    frag_off = int.from_bytes(dados[ip_off + 6:ip_off + 8], "big") & 0x1FFF
    l4 = ip_off + ihl
    if proto in (PROTO_TCP, PROTO_UDP) and frag_off == 0 and len(dados) >= l4 + 4:
        sport, dport = struct.unpack_from("!HH", dados, l4)

    return (".".join(map(str, src)), ".".join(map(str, dst)), sport, dport, proto)


# ==============================================================================
# 2. LEITURA DO .PCAP E EXTRAÇÃO DA MATRIZ DE DEMANDA d_{k,t}
# ==============================================================================
def carregar_demandas(pcap_path: str, duracao: int):
    leitor = ler_pcap(pcap_path)
    next(leitor)  # cabeçalho global

    t0 = None
    total_pacotes = 0
    bytes_por_fluxo_t = defaultdict(int)
    fluxos_unicos = set()
    max_t = duracao

    for _, dados, ts in leitor:
        total_pacotes += 1
        if t0 is None:
            t0 = ts
        ip_off = offset_ipv4(dados)
        if ip_off is None:
            continue

        t = int(max(0.0, ts - t0)) + 1
        max_t = max(max_t, t)

        fluxo = extrair_5_tupla(dados, ip_off)
        fluxos_unicos.add(fluxo)
        # Usa o tamanho capturado do quadro para contabilizar a taxa do enlace
        bytes_por_fluxo_t[(fluxo, t)] += len(dados)

    if t0 is None:
        raise ValueError(f"O arquivo {pcap_path} não tem pacotes.")

    lista_fluxos = sorted(list(fluxos_unicos))
    T = list(range(1, max_t + 1))

    # Converte bytes em cada janela de 1s para Mbps: (bytes * 8) / 10^6
    demanda_mbps = {}
    for k_idx, fluxo in enumerate(lista_fluxos):
        for t in T:
            bits = bytes_por_fluxo_t[(fluxo, t)] * 8.0
            demanda_mbps[(k_idx, t)] = bits / 1_000_000.0

    return total_pacotes, t0, lista_fluxos, T, demanda_mbps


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
def checksum_ipv4(cabecalho: bytes) -> int:
    soma = sum(struct.unpack(f"!{len(cabecalho) // 2}H", cabecalho))
    while soma >> 16:
        soma = (soma & 0xFFFF) + (soma >> 16)
    return ~soma & 0xFFFF


def gerar_pcap_marcado(input_path: str, t0: float, tabela_rotas: dict, output_path: str):
    leitor = ler_pcap(input_path)
    with open(output_path, "wb") as saida:
        # Mantém o cabeçalho global e os cabeçalhos de registro originais (timestamps intactos)
        saida.write(next(leitor))
        for cab_reg, dados, ts in leitor:
            ip_off = offset_ipv4(dados)
            if ip_off is not None:
                t = int(max(0.0, ts - t0)) + 1
                fluxo = extrair_5_tupla(dados, ip_off)

                caminho = tabela_rotas.get((fluxo, t), 2)
                dscp = DSCP_CIMA if caminho == 1 else DSCP_BAIXO

                # Preserva os 2 bits menos significativos (ECN) e grava o DSCP nos 6 bits superiores
                pkt = bytearray(dados)
                pkt[ip_off + 1] = (dscp << 2) | (pkt[ip_off + 1] & 0x03)

                # Recalcula o checksum IPv4 sobre o cabeçalho com o campo zerado
                ihl = (pkt[ip_off] & 0x0F) * 4
                pkt[ip_off + 10:ip_off + 12] = b"\x00\x00"
                struct.pack_into("!H", pkt, ip_off + 10, checksum_ipv4(bytes(pkt[ip_off:ip_off + ihl])))
                dados = pkt

            saida.write(cab_reg)
            saida.write(dados)

    print(f"\nArquivo marcado salvo com sucesso em: {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Otimiza as rotas por fluxo e marca o pcap com DSCP")
    parser.add_argument("-t", "--duracao", type=int, default=DURACAO_PADRAO_SEG,
                        help="Duração do experimento em segundos (mesmo -t da topologia)")
    parser.add_argument("-i", "--input", default=INPUT_PCAP, help="pcap capturado")
    parser.add_argument("-o", "--output", default=OUTPUT_PCAP, help="pcap marcado de saída")
    args = parser.parse_args()

    total_pacotes, t0, fluxos, T, demandas = carregar_demandas(args.input, args.duracao)
    print(f"Total de pacotes lidos: {total_pacotes} | Fluxos distintos (K): {len(fluxos)}")
    if len(T) > args.duracao + 1:
        print(f"AVISO: a captura tem {len(T)} s, mais que a duração informada ({args.duracao} s).")
    rotas = resolver_mcfp(fluxos, T, demandas, args.duracao)
    gerar_pcap_marcado(args.input, t0, rotas, args.output)
