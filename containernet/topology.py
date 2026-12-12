#!/usr/bin/env python3
import os
import argparse
from time import sleep
from mininet.net import Containernet
from mininet.node import Controller, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from customs import orchestrate

# Log por pacote (--log-file/--log-flush) e pcaps por porta do simple_switch, para depuração.
# Ligado, limita cada switch a ~3000 pps e causa perda de base no experimento (~8300 pps).
BMV2_DEBUG = False


def create_nodes(net):
    nodes_dict = {}

    info('*** Adding Network Nodes (Switches and Docker Containers)\n')
    
    nodes_dict['s1'] = net.addDocker('s1', dimage='inetrm-bmv2', network_mode='none', volumes=["/tmp:/tmp"])
    nodes_dict['s2'] = net.addDocker('s2', dimage='inetrm-bmv2', network_mode='none', volumes=["/tmp:/tmp"])
    nodes_dict['s3'] = net.addDocker('s3', dimage='inetrm-bmv2', network_mode='none', volumes=["/tmp:/tmp"])
    nodes_dict['s4'] = net.addDocker('s4', dimage='inetrm-bmv2', network_mode='none', volumes=["/tmp:/tmp"])
    nodes_dict['h1'] = net.addDocker('h1', dimage='inetrm-host', ip='10.0.0.1', network_mode='none', volumes=["/tmp:/tmp"])
    nodes_dict['h2'] = net.addDocker('h2', dimage='inetrm-host', ip='10.0.0.2', network_mode='none', volumes=["/tmp:/tmp"])

    return nodes_dict

def create_links(net, nodes_dict):
    info('*** Linking topology\n')
    net.addLink(nodes_dict['s1'], nodes_dict['h1'], addr1='00:00:00:00:00:01', addr2='00:00:00:00:00:02')
    net.addLink(nodes_dict['s1'], nodes_dict['s2'], addr1='00:00:00:00:00:03', addr2='00:00:00:00:00:04')
    net.addLink(nodes_dict['s1'], nodes_dict['s3'], addr1='00:00:00:00:00:05', addr2='00:00:00:00:00:06')
    net.addLink(nodes_dict['s1'], nodes_dict['s4'], addr1='00:00:00:00:00:07', addr2='00:00:00:00:00:08')
    net.addLink(nodes_dict['s4'], nodes_dict['s2'], addr1='00:00:00:00:00:09', addr2='00:00:00:00:00:10')
    net.addLink(nodes_dict['s4'], nodes_dict['s3'], addr1='00:00:00:00:00:11', addr2='00:00:00:00:00:12')
    net.addLink(nodes_dict['s4'], nodes_dict['h2'], addr1='00:00:00:00:00:13', addr2='00:00:00:00:00:14')

def start_bmv2(node, p4_name, device_id, thrift_port):
    p4_source = f"/tmp/compile/{p4_name}.p4"
    json_output = f"{p4_name}.json"

    info(f'--> Compiling P4 for {node.name}...\n')
    # SWITCH_ID identifica o switch nos registros INT (s2 e s3 compilam o mesmo programa)
    node.cmd(f'p4c --target bmv2 --arch v1model -DSWITCH_ID={device_id} {p4_source}')

    interfaces = [i for i in node.intfNames() if i != 'lo']

    # sobe as interfaces ANTES de iniciar o switch; MTU maior para caber o cabeçalho INT
    for intf in interfaces:
        node.cmd(f'ip link set dev {intf} mtu 9000 up')

    if_args = " ".join(f"-i {idx+1}@{intf}" for idx, intf in enumerate(interfaces))
    debug = f"--pcap /tmp --log-file /tmp/{node.name} --log-flush " if BMV2_DEBUG else ""
    info(f'--> Starting simple_switch for {node.name}...\n')
    node.cmd(f'simple_switch {debug}'
             f'--device-id {device_id} --thrift-port {thrift_port} '
             f'{if_args} {json_output} &')
    sleep(2)  # dá tempo de o switch subir e anexar as portas

def post_init(nodes_dict):
    info('*** Compiling P4, starting simple_switch in BMv2 nodes and orchestrating via custom scripts\n')
    
    start_bmv2(nodes_dict['s1'], 'loadbalancer', 1, 9091)
    start_bmv2(nodes_dict['s2'], 'passthrough', 2, 9092)
    start_bmv2(nodes_dict['s3'], 'passthrough', 3, 9093)
    start_bmv2(nodes_dict['s4'], 'reflux', 4, 9094) 

    orchestrate(nodes_dict, duration)
    return

def parse_arguments():
    parser = argparse.ArgumentParser(description="Containernet Topology")
    parser.add_argument('-t', '--time', type=int, default=600, help="Duration of monitoring (s)")
    return parser.parse_args()

def main():
    args = parse_arguments()
    global duration 
    duration = args.time

    net = Containernet(controller=Controller)

    info('*** Adding Controller\n')
    net.addController('c0')

    nodes_dict = create_nodes(net)
    
    create_links(net, nodes_dict)

    info('*** Starting the network\n')
    net.start()    

    post_init(nodes_dict)

    info('*** Starting Mininet CLI\n')
    CLI(net)
    # sleep(duration)

    info('*** Stopping the network\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    main()
