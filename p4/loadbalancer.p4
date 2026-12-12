/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

// Id do switch nos registros INT (topology.py passa -DSWITCH_ID=<device-id>)
#ifndef SWITCH_ID
#define SWITCH_ID 1
#endif

const bit<16> TYPE_IPV4      = 0x0800;
const bit<16> TYPE_INT       = 0x88B5;  // EtherType experimental IEEE (INT entre Ethernet e IPv4)
const bit<8>  PROTO_TCP      = 6;
const bit<8>  PROTO_UDP      = 17;

const bit<8>  MAX_HOPS       = 4;

// DSCP gravado pelo marcador.py
const bit<6>  DSCP_CIMA      = 10;  // Caminho 1 -> s2
const bit<6>  DSCP_BAIXO     = 20;  // Caminho 2 -> s3

// Mapeamento de portas do s1 (ajuste conforme seu Mininet)
const bit<9> PORT_H1 = 1;
const bit<9> PORT_S2 = 2;
const bit<9> PORT_S3 = 3;
const bit<9> PORT_S4 = 4;

/*************************************************************************
*********************** H E A D E R S  ***********************************
*************************************************************************/

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

// INT: shim (4 bytes) seguido de hop_count registros de salto (22 bytes cada),
// o mais recente primeiro
header int_shim_t {
    bit<8>  hop_count;
    bit<8>  reserved;
    bit<16> next_proto;     // EtherType original (ex: 0x0800 para IPv4)
}

header int_hop_t {
    bit<8>  switch_id;
    bit<8>  ingress_port;
    bit<8>  egress_port;
    bit<24> enq_qdepth;     // Tamanho da fila ao entrar na fila de saída
    bit<32> deq_timedelta;  // Tempo na fila (us)
    bit<48> ingress_ts;     // Relógio local do switch (us)
    bit<48> egress_ts;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> totalLen;
    bit<16> identification;
    bit<3>  flags;
    bit<13> fragOffset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdrChecksum;
    bit<32> srcAddr;
    bit<32> dstAddr;
}

header tcp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<3>  res;
    bit<3>  ecn;
    bit<6>  ctrl;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

header udp_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> length;
    bit<16> checksum;
}

struct metadata {
    bit<1>  ecmp_select;
    bit<16> l4_srcPort;     // Portas L4 (TCP ou UDP) usadas no hash
    bit<16> l4_dstPort;
    bit<8>  hops_restantes; // Contador do laço de parsing dos saltos INT
}

struct headers {
    ethernet_t       ethernet;
    int_shim_t       int_shim;
    int_hop_t[4]     int_hops;
    ipv4_t           ipv4;
    tcp_t            tcp;
    udp_t            udp;
}

/*************************************************************************
*********************** P A R S E R  ***********************************
*************************************************************************/

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_INT:  parse_int_shim;
            TYPE_IPV4: parse_ipv4;
            default:   accept;
        }
    }

    state parse_int_shim {
        packet.extract(hdr.int_shim);
        meta.hops_restantes = hdr.int_shim.hop_count;
        transition parse_int_hops;
    }

    state parse_int_hops {
        transition select(meta.hops_restantes) {
            0:       parse_int_fim;
            default: parse_int_hop;
        }
    }

    state parse_int_hop {
        packet.extract(hdr.int_hops.next);
        meta.hops_restantes = meta.hops_restantes - 1;
        transition parse_int_hops;
    }

    state parse_int_fim {
        transition select(hdr.int_shim.next_proto) {
            TYPE_IPV4: parse_ipv4;
            default:   accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            PROTO_TCP: parse_tcp;
            PROTO_UDP: parse_udp;
            default:   accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        meta.l4_srcPort = hdr.tcp.srcPort;
        meta.l4_dstPort = hdr.tcp.dstPort;
        transition accept;
    }

    state parse_udp {
        packet.extract(hdr.udp);
        meta.l4_srcPort = hdr.udp.srcPort;
        meta.l4_dstPort = hdr.udp.dstPort;
        transition accept;
    }
}

/*************************************************************************
************   C H E C K S U M    V E R I F I C A T I O N   *************
*************************************************************************/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    // INT ligado/desligado em tempo de execução (customs.py escreve 1 no modo tcpreplay).
    // Desligado por padrão para não quebrar o iperf3 ao vivo, já que h2 não entende o INT.
    register<bit<1>>(1) int_enabled;

    action drop() {
        mark_to_drop(standard_metadata);
    }

    apply {
        // Tráfego de retorno vindo de s4 -> encaminha direto para h1
        if (standard_metadata.ingress_port == PORT_S4) {
            standard_metadata.egress_spec = PORT_H1;
        }
        // Tráfego de ida vindo de h1 -> rota pelo DSCP ou balanceamento 50/50 entre s2 e s3
        else if (standard_metadata.ingress_port == PORT_H1) {
            if (hdr.ipv4.isValid() && (hdr.tcp.isValid() || hdr.udp.isValid())) {
                bit<6> dscp = hdr.ipv4.diffserv[7:2];
                if (dscp == DSCP_CIMA) {
                    standard_metadata.egress_spec = PORT_S2;
                } else if (dscp == DSCP_BAIXO) {
                    standard_metadata.egress_spec = PORT_S3;
                } else {
                    // Hash da 5-tupla para manter pacotes do mesmo fluxo no mesmo caminho
                    hash(meta.ecmp_select,
                         HashAlgorithm.crc16,
                         (bit<1>)0,
                         { hdr.ipv4.srcAddr,
                           hdr.ipv4.dstAddr,
                           hdr.ipv4.protocol,
                           meta.l4_srcPort,
                           meta.l4_dstPort },
                         (bit<2>)2);

                    if (meta.ecmp_select == 0) {
                        standard_metadata.egress_spec = PORT_S2;
                    } else {
                        standard_metadata.egress_spec = PORT_S3;
                    }
                }
            } else {
                // Pacotes não-TCP/UDP (ex: ARP) vão por s2 por padrão
                standard_metadata.egress_spec = PORT_S2;
            }

            // Fonte do INT: insere o shim nos pacotes IPv4 de ida
            bit<1> int_on;
            int_enabled.read(int_on, 0);
            if (int_on == 1 && hdr.ipv4.isValid() && !hdr.int_shim.isValid()) {
                hdr.int_shim.setValid();
                hdr.int_shim.hop_count  = 0;
                hdr.int_shim.reserved   = 0;
                hdr.int_shim.next_proto = hdr.ethernet.etherType;
                hdr.ethernet.etherType  = TYPE_INT;
            }
        } else {
            drop();
        }
    }
}

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {

    apply {
        // Adiciona o salto de s1 apenas no sentido de ida (saindo para s2 ou s3)
        if (hdr.int_shim.isValid() && hdr.int_shim.hop_count < MAX_HOPS &&
           (standard_metadata.egress_port == PORT_S2 || standard_metadata.egress_port == PORT_S3)) {
            hdr.int_hops.push_front(1);
            hdr.int_hops[0].setValid();
            hdr.int_hops[0].switch_id     = SWITCH_ID;
            hdr.int_hops[0].ingress_port  = (bit<8>)standard_metadata.ingress_port;
            hdr.int_hops[0].egress_port   = (bit<8>)standard_metadata.egress_port;
            hdr.int_hops[0].enq_qdepth    = (bit<24>)standard_metadata.enq_qdepth;
            hdr.int_hops[0].deq_timedelta = standard_metadata.deq_timedelta;
            hdr.int_hops[0].ingress_ts    = standard_metadata.ingress_global_timestamp;
            hdr.int_hops[0].egress_ts     = standard_metadata.egress_global_timestamp;
            hdr.int_shim.hop_count = hdr.int_shim.hop_count + 1;
        }
    }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   **************
*************************************************************************/

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.int_shim);
        packet.emit(hdr.int_hops);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
        packet.emit(hdr.udp);
    }
}

/*************************************************************************
***********************  S W I T C H  ************************************
*************************************************************************/

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
