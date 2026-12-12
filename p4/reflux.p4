/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

// Id do switch nos registros INT (topology.py passa -DSWITCH_ID=<device-id>)
#ifndef SWITCH_ID
#define SWITCH_ID 4
#endif

const bit<16> TYPE_INT  = 0x88B5;
const bit<8>  MAX_HOPS  = 4;

const bit<9> PORT_S2 = 2;
const bit<9> PORT_S3 = 3;
const bit<9> PORT_H2 = 4;
const bit<9> PORT_S1 = 1;

header ethernet_t {
    bit<48> dstAddr;
    bit<48> srcAddr;
    bit<16> etherType;
}

header int_shim_t {
    bit<8>  hop_count;
    bit<8>  reserved;
    bit<16> next_proto;
}

header int_hop_t {
    bit<8>  switch_id;
    bit<8>  ingress_port;
    bit<8>  egress_port;
    bit<24> enq_qdepth;
    bit<32> deq_timedelta;
    bit<48> ingress_ts;
    bit<48> egress_ts;
}

struct metadata {
    bit<8> hops_restantes;
}

struct headers {
    ethernet_t   ethernet;
    int_shim_t   int_shim;
    int_hop_t[4] int_hops;
}

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {
    state start {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_INT: parse_int_shim;
            default:  accept;
        }
    }

    state parse_int_shim {
        packet.extract(hdr.int_shim);
        meta.hops_restantes = hdr.int_shim.hop_count;
        transition parse_int_hops;
    }

    state parse_int_hops {
        transition select(meta.hops_restantes) {
            0:       accept;
            default: parse_int_hop;
        }
    }

    state parse_int_hop {
        packet.extract(hdr.int_hops.next);
        meta.hops_restantes = meta.hops_restantes - 1;
        transition parse_int_hops;
    }
}

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {
    apply {
        // Tráfego de ida vindo de s2 ou s3 -> encaminha para h2
        if (standard_metadata.ingress_port == PORT_S2 ||
            standard_metadata.ingress_port == PORT_S3) {
            standard_metadata.egress_spec = PORT_H2;
        }
        // Tráfego de volta vindo de h2 -> vai direto pelo link com s1
        else if (standard_metadata.ingress_port == PORT_H2) {
            standard_metadata.egress_spec = PORT_S1;
        } else {
            mark_to_drop(standard_metadata);
        }
    }
}

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply {
        // Sink: adiciona o último salto e mantém o INT no pacote; o tcpdump de h2 o captura
        if (hdr.int_shim.isValid() && hdr.int_shim.hop_count < MAX_HOPS &&
            standard_metadata.egress_port == PORT_H2) {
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

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.int_shim);
        packet.emit(hdr.int_hops);
    }
}

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
