import os
import shutil
from datetime import datetime
from pathlib import Path
from time import sleep

from mininet.log import info

# Resultados de cada execução vão para <raiz do projeto>/results/<timestamp>/
RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"

# Janela de degradação da rede: minutos 5 a 7
INICIO_DEGRADACAO_SEG = 300
FIM_DEGRADACAO_SEG = 420

def set_rate_mbps(node, mbps):
    """Limita a taxa de saída de todas as interfaces do nó (em Mbit/s) via tc tbf."""
    for intf in node.intfNames():
        if intf == 'lo':
            continue
        node.cmd(f"tc qdisc replace dev {intf} root tbf rate {mbps}mbit burst 32kb latency 50ms")

def orchestrate(nodes_dict, duration):
    """ 
    Insert custom orchestration here.
    Nodes are called via nodes_dict['node_name']. Use the .cmd method to call bash commands.
    e.g.: nodes_dict['h1'].cmd(f"bash -c 'scripts/custom-script.sh {duration}'")
    """
    h1 = nodes_dict['h1']
    h2 = nodes_dict['h2']
    s1 = nodes_dict['s1']
    s2 = nodes_dict['s2']
    s3 = nodes_dict['s3']
    s4 = nodes_dict['s4']

    # Os containers só enxergam o /tmp do host, então gravam numa pasta temporária
    # da execução, que é movida para results/ no final
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    run_tmp = f"/tmp/optimize-lb-{timestamp}"
    os.makedirs(run_tmp)

    set_rate_mbps(s1, 100)
    set_rate_mbps(s2, 100)
    set_rate_mbps(s3, 100)
    set_rate_mbps(s4, 100)

    h2.cmd("arp -s 10.0.0.1 00:00:00:00:00:02")
    h1.cmd("arp -s 10.0.0.2 00:00:00:00:00:14")

    h1.cmd("sysctl -w net.ipv4.tcp_timestamps=0")
    h1.cmd("sysctl -w net.ipv4.tcp_window_scaling=0")
    h2.cmd("sysctl -w net.ipv4.tcp_timestamps=0")
    h2.cmd("sysctl -w net.ipv4.tcp_window_scaling=0")

    h1.cmd("ethtool -K h1-eth0 tx off rx off")
    h2.cmd("ethtool -K h2-eth0 tx off rx off")

    h1.cmd(f"tcpdump -i h1-eth0 -s0 -nn -e -l -w {run_tmp}/dump-h1.pcap &")
    h2.cmd(f"tcpdump -i h2-eth0 -s0 -nn -e -l -w {run_tmp}/dump-h2.pcap &")

    # h2.cmd("python3 scripts/receiver.py --iface h2-eth0 --output /tmp/telemetry.csv &")
    # h1.cmd("python3 scripts/sender.py --iface h1-eth0 --dst-ip 10.0.0.2 --dst-mac 00:00:00:00:00:14 &")

    h2.cmd(f"iperf3 -s >> {run_tmp}/iperf-err.log &")
    sleep(1)
    h1.cmd(f"iperf3 -c 10.0.0.2 -J -P 3 -u -b 32M -t {duration} --logfile {run_tmp}/h1-iperf.json >> {run_tmp}/iperf-err.log &")

    sleep(INICIO_DEGRADACAO_SEG)

    set_rate_mbps(s2, 30)
    set_rate_mbps(s3, 90)

    sleep(FIM_DEGRADACAO_SEG - INICIO_DEGRADACAO_SEG)

    set_rate_mbps(s2, 100)
    set_rate_mbps(s3, 100)

    sleep(max(0, duration - FIM_DEGRADACAO_SEG))

    # Espera o cliente iperf terminar de escrever o JSON
    h1.cmd('while pgrep -x iperf3 > /dev/null; do sleep 1; done')

    h1.cmd('killall -SIGINT tcpdump')
    h2.cmd('killall -SIGINT tcpdump iperf3')
    sleep(1)  # dá tempo de o tcpdump fechar os pcaps

    run_dir = RESULTS_DIR / timestamp
    RESULTS_DIR.mkdir(exist_ok=True)
    shutil.move(run_tmp, run_dir)

    # Containernet roda como root: devolve os arquivos ao usuário que chamou o sudo
    if 'SUDO_UID' in os.environ:
        uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
        for path in [RESULTS_DIR, run_dir, *run_dir.iterdir()]:
            os.chown(path, uid, gid)

    info(f'*** Resultados salvos em {run_dir}\n')
    return
