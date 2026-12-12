import json
import os
import shutil
from datetime import datetime
from time import sleep

from mininet.log import info

# Resultados de cada execução vão para /tmp/optimise-lb/<timestamp>/
# (/tmp é o único volume compartilhado entre containers e host)
RESULTS_DIR = "/tmp/optimise-lb"

# Pasta de entrada: cada execução consome o primeiro .pcap (ordem alfabética) e o reproduz
# com tcpreplay em h1; vazia = iperf3
ENTRADA_DIR = f"{RESULTS_DIR}/entrada"

# Janela de degradação da rede, como fração da duração do experimento
# (com 600 s: minutos 5 a 7)
INICIO_DEGRADACAO_FRAC = 0.5
FIM_DEGRADACAO_FRAC = 0.7

# Capacidades (Mbit/s) dos switches do meio, fora e dentro da janela de degradação
CAP_NORMAL_MBPS = 100
CAP_DEGRADADA_MBPS = {'s2': 30, 's3': 90}

# Tráfego do iperf3: muitos fluxos pequenos dão ao balanceador granularidade para dividir a carga
# (12 x 8 Mbit/s = 96 Mbit/s no total, o mesmo volume de antes com 3 x 32 Mbit/s)
NUM_FLUXOS = 12
TAXA_POR_FLUXO = "8M"
# Datagrama fixo (quadro de 1490 bytes): não depende do MTU e deixa folga para os 70 bytes do INT
TAMANHO_DATAGRAMA = 1448

def set_rate_mbps(node, mbps):
    """Limita a taxa de saída de todas as interfaces do nó (em Mbit/s) via tc tbf."""
    for intf in node.intfNames():
        if intf == 'lo':
            continue
        node.cmd(f"tc qdisc replace dev {intf} root tbf rate {mbps}mbit burst 32kb latency 50ms")

def pegar_pcap_de_entrada(run_dir):
    """Move o primeiro .pcap de ENTRADA_DIR para run_dir e retorna o novo caminho (ou None)."""
    os.makedirs(ENTRADA_DIR, exist_ok=True)
    os.chmod(ENTRADA_DIR, 0o777)  # a topologia roda como root; o usuário precisa copiar para cá

    pcaps = sorted(f for f in os.listdir(ENTRADA_DIR) if f.endswith('.pcap'))
    if not pcaps:
        return None

    destino = f"{run_dir}/{pcaps[0]}"
    shutil.move(f"{ENTRADA_DIR}/{pcaps[0]}", destino)
    info(f'*** Reproduzindo {pcaps[0]} ({len(pcaps) - 1} restante(s) em {ENTRADA_DIR})\n')
    return destino

def orchestrate(nodes_dict, duration):
    """ 
    Insert custom orchestration here.
    Nodes are called via nodes_dict['node_name']. Use the .cmd method to call bash commands.
    e.g.: nodes_dict['h1'].cmd(f"bash -c 'scripts/custom-script.sh {duration}'")

    Se houver um .pcap em ENTRADA_DIR, h1 o reproduz com tcpreplay (em vez do iperf3) e o INT
    é ligado no s1.
    """
    h1 = nodes_dict['h1']
    h2 = nodes_dict['h2']
    s1 = nodes_dict['s1']
    s2 = nodes_dict['s2']
    s3 = nodes_dict['s3']
    s4 = nodes_dict['s4']

    run_dir = f"{RESULTS_DIR}/{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    os.makedirs(run_dir)

    pcap = pegar_pcap_de_entrada(run_dir)

    inicio_degradacao = int(duration * INICIO_DEGRADACAO_FRAC)
    fim_degradacao = int(duration * FIM_DEGRADACAO_FRAC)

    # Metadados lidos pelo analise.py
    with open(f"{run_dir}/meta.json", "w") as f:
        json.dump({
            'modo': os.path.splitext(os.path.basename(pcap))[0] if pcap else 'iperf',
            'pcap': pcap,
            'duracao': duration,
            'inicio_degradacao': inicio_degradacao,
            'fim_degradacao': fim_degradacao,
            'cap_normal_mbps': CAP_NORMAL_MBPS,
            'cap_degradada_mbps': CAP_DEGRADADA_MBPS,
        }, f, indent=2)

    set_rate_mbps(s1, CAP_NORMAL_MBPS)
    set_rate_mbps(s2, CAP_NORMAL_MBPS)
    set_rate_mbps(s3, CAP_NORMAL_MBPS)
    set_rate_mbps(s4, CAP_NORMAL_MBPS)

    # Frames com INT passam de 1500 bytes; h2 precisa aceitá-los para o tcpdump capturar.
    # h1 fica com o MTU padrão: com MTU maior o iperf3 gera datagramas jumbo, que estouram o MTU com o INT
    h2.cmd("ip link set dev h2-eth0 mtu 9000")

    h2.cmd("arp -s 10.0.0.1 00:00:00:00:00:02")
    h1.cmd("arp -s 10.0.0.2 00:00:00:00:00:14")

    h1.cmd("sysctl -w net.ipv4.tcp_timestamps=0")
    h1.cmd("sysctl -w net.ipv4.tcp_window_scaling=0")
    h2.cmd("sysctl -w net.ipv4.tcp_timestamps=0")
    h2.cmd("sysctl -w net.ipv4.tcp_window_scaling=0")

    h1.cmd("ethtool -K h1-eth0 tx off rx off")
    h2.cmd("ethtool -K h2-eth0 tx off rx off")

    h1.cmd(f"tcpdump -i h1-eth0 -s0 -nn -e -l -w {run_dir}/dump-h1.pcap &")
    h2.cmd(f"tcpdump -i h2-eth0 -s0 -nn -e -l -w {run_dir}/dump-h2.pcap &")

    # h2.cmd("python3 scripts/receiver.py --iface h2-eth0 --output /tmp/telemetry.csv &")
    # h1.cmd("python3 scripts/sender.py --iface h1-eth0 --dst-ip 10.0.0.2 --dst-mac 00:00:00:00:00:14 &")

    if pcap:
        # Só o sentido h1 -> h2 é reproduzido (/tmp é compartilhado com os containers)
        h1.cmd(f"tcpdump -r {pcap} -w {run_dir}/replay.pcap 'src host 10.0.0.1'")
        os.remove(pcap)

        s1.cmd("echo 'register_write MyIngress.int_enabled 0 1' | simple_switch_CLI --thrift-port 9091")

        sleep(1)
        h1.cmd(f"tcpreplay -i h1-eth0 {run_dir}/replay.pcap > {run_dir}/tcpreplay.log 2>&1 &")
        processo = 'tcpreplay'
    else:
        h2.cmd(f"iperf3 -s >> {run_dir}/iperf-err.log &")
        sleep(1)
        h1.cmd(f"iperf3 -c 10.0.0.2 -J -P {NUM_FLUXOS} -u -b {TAXA_POR_FLUXO} -l {TAMANHO_DATAGRAMA} -t {duration} --logfile {run_dir}/h1-iperf.json >> {run_dir}/iperf-err.log &")
        processo = 'iperf3'

    sleep(inicio_degradacao)

    set_rate_mbps(s2, CAP_DEGRADADA_MBPS['s2'])
    set_rate_mbps(s3, CAP_DEGRADADA_MBPS['s3'])

    sleep(fim_degradacao - inicio_degradacao)

    set_rate_mbps(s2, CAP_NORMAL_MBPS)
    set_rate_mbps(s3, CAP_NORMAL_MBPS)

    sleep(duration - fim_degradacao)

    # Espera o gerador de tráfego terminar (o iperf ainda escreve o JSON)
    h1.cmd(f'while pgrep -x {processo} > /dev/null; do sleep 1; done')

    h1.cmd('killall -SIGINT tcpdump')
    h2.cmd('killall -SIGINT tcpdump iperf3')
    sleep(1)  # dá tempo de o tcpdump fechar os pcaps

    info(f'*** Resultados salvos em {run_dir}\n')
    return
