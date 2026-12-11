/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

const bit<16> TYPE_TELEMETRY = 0x1234;
const bit<16> TYPE_IPV4      = 0x0800;
const bit<8>  PROTO_TCP      = 6;
const bit<8>  PROTO_UDP      = 17;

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

// Cabeçalho customizado (alinhado em múltiplos de 8 bits = 38 bytes)
header telemetry_t {
    bit<64> h1_tx_ts;       // Timestamp de saída em h1
    bit<64> h2_rx_ts;       // Timestamp de chegada em h2 (preenchido no h2)
    bit<32> s1_qdepth;      // Tamanho da fila ao entrar na fila de saída em s1
    bit<64> s1_ingress_ts;  // Timestamp de chegada em s1
    bit<64> s1_egress_ts;   // Timestamp de saída em s1
    bit<16> next_proto;     // Próximo protocolo (ex: 0x0800 para IPv4)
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
}

struct headers {
    ethernet_t  ethernet;
    telemetry_t telemetry;
    ipv4_t      ipv4;
    tcp_t       tcp;
    udp_t       udp;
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
            TYPE_TELEMETRY: parse_telemetry;
            TYPE_IPV4:      parse_ipv4;
            default:        accept;
        }
    }

    state parse_telemetry {
        packet.extract(hdr.telemetry);
        transition select(hdr.telemetry.next_proto) {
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

    action drop() {
        mark_to_drop(standard_metadata);
    }

    apply {
        // Tráfego de retorno vindo de s4 -> encaminha direto para h1
        if (standard_metadata.ingress_port == PORT_S4) {
            standard_metadata.egress_spec = PORT_H1;
        }
        // Tráfego de ida vindo de h1 -> balanceamento 50/50 entre s2 e s3
        else if (standard_metadata.ingress_port == PORT_H1) {
            if (hdr.ipv4.isValid() && (hdr.tcp.isValid() || hdr.udp.isValid())) {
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
            } else {
                // Pacotes não-TCP/UDP (ex: ARP) vão por s2 por padrão
                standard_metadata.egress_spec = PORT_S2;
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
        // Preenche telemetria apenas no sentido de ida (saindo para s2 ou s3)
        if (hdr.telemetry.isValid() &&
           (standard_metadata.egress_port == PORT_S2 || standard_metadata.egress_port == PORT_S3)) {
            hdr.telemetry.s1_qdepth     = (bit<32>)standard_metadata.enq_qdepth;
            hdr.telemetry.s1_ingress_ts = (bit<64>)standard_metadata.ingress_global_timestamp;
            hdr.telemetry.s1_egress_ts  = (bit<64>)standard_metadata.egress_global_timestamp;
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
        packet.emit(hdr.telemetry);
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
