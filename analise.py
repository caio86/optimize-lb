"""
Compara duas execuções do experimento (sem marcação × com marcação) a partir das
capturas de h1 (tx) e h2 (rx, com o cabeçalho INT inserido pelos switches).

Uso:
    python analise.py --sem /tmp/optimise-lb/<ts_original> --com /tmp/optimise-lb/<ts_marcado> \
                      -o graphs/comparacao_int
"""
import argparse
import json
import os
import struct

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scapy.utils import RawPcapReader

# ==============================================================================
# 1. FORMATO DOS PACOTES
# ==============================================================================
TYPE_IPV4 = 0x0800
TYPE_INT = 0x88B5
PROTO_UDP = 17
IP_H1 = bytes([10, 0, 0, 1])

INT_SHIM_LEN = 4   # hop_count, reserved, next_proto
INT_HOP_LEN = 22   # switch_id, in, out, enq_qdepth(24), deq_timedelta(32), ingress_ts(48), egress_ts(48)

# Switches do meio: switch_id -> nome do caminho (mesma convenção do marcador.py)
CAMINHOS = {2: "s2 (caminho 1)", 3: "s3 (caminho 2)"}
SWITCHES = [1, 2, 3, 4]

# Cores (paleta categórica validada; a identidade sempre vem com legenda/rótulo)
COR_SWITCH = {1: "#4a3aa7", 2: "#2a78d6", 3: "#eb6834", 4: "#008300"}
COR_EXECUCAO = {"sem": "#52514e", "com": "#1baf7a"}
ROTULO_EXECUCAO = {"sem": "Sem marcação", "com": "Com marcação"}
COR_DEGRADACAO = "#e9e8e4"


def _udp_iperf(data: bytes, ip_off: int):
    """Extrai (src, dst, sport, dport, pcount, dscp, ip_len) de um datagrama UDP do iperf3."""
    if len(data) < ip_off + 20 or data[ip_off + 9] != PROTO_UDP:
        return None
    ihl = (data[ip_off] & 0x0F) * 4
    u = ip_off + ihl
    if len(data) < u + 20:  # cabeçalho UDP + 12 bytes do cabeçalho do iperf3
        return None
    sport, dport = struct.unpack_from("!HH", data, u)
    # Payload do iperf3: tv_sec (4), tv_usec (4), pcount (4)
    (pcount,) = struct.unpack_from("!I", data, u + 16)
    src = data[ip_off + 12: ip_off + 16]
    dst = data[ip_off + 16: ip_off + 20]
    return src, dst, sport, dport, pcount, data[ip_off + 1] >> 2


def _ts(meta) -> float:
    return meta.sec + meta.usec / 1e6


def ler_tx(path: str) -> pd.DataFrame:
    """Pacotes UDP enviados por h1 (captura em h1-eth0, sem INT)."""
    linhas = []
    for data, meta in RawPcapReader(path):
        if len(data) < 14 or struct.unpack_from("!H", data, 12)[0] != TYPE_IPV4:
            continue
        r = _udp_iperf(data, 14)
        if r is None or r[0] != IP_H1:
            continue
        _, _, sport, dport, pcount, dscp = r
        linhas.append((_ts(meta), sport, dport, pcount, dscp, meta.wirelen))
    return pd.DataFrame(linhas, columns=["ts", "sport", "dport", "pcount", "dscp", "bytes"])


def ler_rx(path: str) -> pd.DataFrame:
    """Pacotes recebidos em h2, com os saltos INT (o mais recente primeiro: s4, meio, s1)."""
    linhas = []
    for data, meta in RawPcapReader(path):
        if len(data) < 14:
            continue
        ethertype = struct.unpack_from("!H", data, 12)[0]
        hops = []
        if ethertype == TYPE_INT:
            n = data[14]
            for i in range(n):
                o = 14 + INT_SHIM_LEN + INT_HOP_LEN * i
                sw, _, _ = data[o], data[o + 1], data[o + 2]
                qdepth = int.from_bytes(data[o + 3: o + 6], "big")
                (deq,) = struct.unpack_from("!I", data, o + 6)
                ing = int.from_bytes(data[o + 10: o + 16], "big")
                egr = int.from_bytes(data[o + 16: o + 22], "big")
                hops.append((sw, qdepth, deq, egr - ing))
            ip_off = 14 + INT_SHIM_LEN + INT_HOP_LEN * n
            bytes_int = INT_SHIM_LEN + INT_HOP_LEN * n
        elif ethertype == TYPE_IPV4:
            ip_off, bytes_int = 14, 0
        else:
            continue

        r = _udp_iperf(data, ip_off)
        if r is None or r[0] != IP_H1:
            continue
        _, _, sport, dport, pcount, _ = r

        linha = {
            "ts_rx": _ts(meta), "sport": sport, "dport": dport, "pcount": pcount,
            # Tamanho do quadro sem o INT, comparável à demanda do marcador.py
            "bytes_rx": meta.wirelen - bytes_int,
            "caminho": next((sw for sw, *_ in hops if sw in CAMINHOS), 0),
        }
        for sw, qdepth, deq, lat in hops:
            # O switch do meio (2 ou 3) fica na mesma coluna, separado depois pelo caminho
            pos = "meio" if sw in CAMINHOS else f"s{sw}"
            linha[f"lat_{pos}"] = lat
            linha[f"q_{pos}"] = qdepth
            linha[f"deq_{pos}"] = deq
        linhas.append(linha)
    return pd.DataFrame(linhas)


# ==============================================================================
# 2. MÉTRICAS DE UMA EXECUÇÃO
# ==============================================================================
def carregar_execucao(run_dir: str) -> dict:
    with open(os.path.join(run_dir, "meta.json")) as f:
        meta = json.load(f)

    print(f"Lendo {run_dir} ...")
    tx = ler_tx(os.path.join(run_dir, "dump-h1.pcap"))
    rx = ler_rx(os.path.join(run_dir, "dump-h2.pcap"))
    if tx.empty:
        raise ValueError(f"Nenhum pacote UDP de h1 em {run_dir}/dump-h1.pcap")
    if rx.empty:
        raise ValueError(
            f"Nenhum pacote UDP de h1 chegou em {run_dir}/dump-h2.pcap. Verifique se os quadros "
            "(+70 bytes de INT) cabem no MTU das interfaces dos switches e de h2-eth0."
        )
    if not (rx["caminho"] > 0).any():
        print(f"AVISO: {run_dir}/dump-h2.pcap não tem INT; o caminho de cada pacote fica desconhecido.")

    t0 = tx["ts"].min()
    tx["seg"] = np.floor(tx["ts"] - t0).astype(int)

    # Casa tx <-> rx pelo fluxo e pelo contador de pacotes do iperf3
    df = tx.merge(rx, on=["sport", "dport", "pcount"], how="left")
    df["recebido"] = df["ts_rx"].notna()
    df["atraso_ms"] = (df["ts_rx"] - df["ts"]) * 1000.0
    df["fluxo"] = df["sport"].astype(str) + "→" + df["dport"].astype(str)

    return {"meta": meta, "df": df, "duracao": int(tx["seg"].max()) + 1}


def capacidade(meta: dict, sw: int, segs: np.ndarray) -> np.ndarray:
    nome = f"s{sw}"
    degradada = (segs >= meta["inicio_degradacao"]) & (segs < meta["fim_degradacao"])
    return np.where(degradada, meta["cap_degradada_mbps"][nome], meta["cap_normal_mbps"])


def trocas_de_caminho(df: pd.DataFrame) -> int:
    r = df[df["recebido"] & (df["caminho"] > 0)].sort_values("ts_rx")
    return int(sum((g["caminho"].diff().fillna(0) != 0).sum() for _, g in r.groupby("fluxo")))


def resumo(execs: dict) -> pd.DataFrame:
    linhas = []
    for chave, e in execs.items():
        df, dur = e["df"], e["duracao"]
        rec = df[df["recebido"]]
        linha = {
            "execucao": ROTULO_EXECUCAO[chave],
            "modo": e["meta"]["modo"],
            "fluxos": df["fluxo"].nunique(),
            "pacotes_tx": len(df),
            "vazao_tx_mbps": df["bytes"].sum() * 8 / dur / 1e6,
            "vazao_rx_mbps": rec["bytes_rx"].sum() * 8 / dur / 1e6,
            "perda_pct": 100.0 * (1 - len(rec) / len(df)),
            "atraso_p50_ms": rec["atraso_ms"].quantile(0.50),
            "atraso_p99_ms": rec["atraso_ms"].quantile(0.99),
            "trocas_de_caminho": trocas_de_caminho(df),
        }
        for sw, nome in CAMINHOS.items():
            linha[f"pct_pacotes_{nome.split()[0]}"] = 100.0 * (rec["caminho"] == sw).mean()
        linhas.append(linha)
    return pd.DataFrame(linhas)


# ==============================================================================
# 3. GRÁFICOS
# ==============================================================================
def _estilo(ax, meta=None):
    if meta is not None:
        ax.axvspan(meta["inicio_degradacao"], meta["fim_degradacao"], color=COR_DEGRADACAO, zorder=0, lw=0)
    ax.grid(axis="y", color="#e0dfda", lw=0.8)
    ax.set_axisbelow(True)
    for lado in ("top", "right"):
        ax.spines[lado].set_visible(False)
    for lado in ("left", "bottom"):
        ax.spines[lado].set_color("#9a9994")
    ax.tick_params(colors="#52514e", labelsize=9)


def _salvar(fig, out_dir, nome):
    fig.text(0.99, 0.005, "faixa cinza = janela de degradação", ha="right", va="bottom",
             fontsize=8, color="#52514e")
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    caminho = os.path.join(out_dir, nome)
    fig.savefig(caminho, dpi=150)
    plt.close(fig)
    print(f"  {caminho}")


def plot_caminho_por_fluxo(execs, out_dir):
    """Caminho (s2/s3) de cada fluxo a cada segundo, segundo o INT."""
    fig, axes = plt.subplots(len(execs), 1, figsize=(11, 2.2 + 0.9 * len(execs)), sharex=True, squeeze=False)
    for ax, (chave, e) in zip(axes[:, 0], execs.items()):
        df = e["df"]
        rec = df[df["recebido"] & (df["caminho"] > 0)]
        fluxos = sorted(df["fluxo"].unique())
        for i, fluxo in enumerate(fluxos):
            # Caminho mais usado pelo fluxo em cada segundo
            modo = rec[rec["fluxo"] == fluxo].groupby("seg")["caminho"].agg(lambda s: s.mode().iloc[0])
            for sw in CAMINHOS:
                segs = modo.index[modo == sw]
                ax.broken_barh([(s, 1) for s in segs], (i - 0.35, 0.7), facecolors=COR_SWITCH[sw], lw=0)
        ax.set_yticks(range(len(fluxos)), fluxos, fontsize=8)
        ax.set_ylim(-0.6, len(fluxos) - 0.4)
        ax.set_title(ROTULO_EXECUCAO[chave], loc="left", fontsize=10, color="#0b0b0b")
        _estilo(ax, e["meta"])
        ax.grid(False)
    axes[-1, 0].set_xlabel("Tempo (s)")
    handles = [plt.Rectangle((0, 0), 1, 1, color=COR_SWITCH[sw]) for sw in CAMINHOS]
    fig.legend(handles, CAMINHOS.values(), loc="upper right", ncol=2, frameon=False, fontsize=9)
    fig.suptitle("Caminho de cada fluxo (INT)", x=0.01, ha="left", fontsize=12)
    _salvar(fig, out_dir, "01_caminho_por_fluxo.png")


def plot_carga_por_caminho(execs, out_dir):
    """Mbps recebidos por caminho e capacidade efetiva de cada caminho."""
    fig, axes = plt.subplots(len(execs), 1, figsize=(11, 3.2 * len(execs)), sharex=True, sharey=True, squeeze=False)
    for ax, (chave, e) in zip(axes[:, 0], execs.items()):
        df, meta = e["df"], e["meta"]
        segs = np.arange(e["duracao"])
        rec = df[df["recebido"]]
        for sw, nome in CAMINHOS.items():
            mbps = rec[rec["caminho"] == sw].groupby("seg")["bytes_rx"].sum().reindex(segs, fill_value=0) * 8 / 1e6
            ax.plot(segs, mbps.values, color=COR_SWITCH[sw], lw=2, label=f"Carga {nome}")
            ax.step(segs, capacidade(meta, sw, segs), where="post", color=COR_SWITCH[sw], lw=1.2,
                    ls="--", label=f"Capacidade {nome}")
        ax.set_ylabel("Mbps")
        ax.set_title(ROTULO_EXECUCAO[chave], loc="left", fontsize=10)
        _estilo(ax, meta)
    axes[0, 0].legend(loc="upper left", bbox_to_anchor=(1.0, 1.0), frameon=False, fontsize=9)
    axes[-1, 0].set_xlabel("Tempo (s)")
    fig.suptitle("Carga recebida por caminho", x=0.01, ha="left", fontsize=12)
    _salvar(fig, out_dir, "02_carga_por_caminho.png")


def plot_perda(execs, out_dir):
    """Perda (%) por segundo: total e por fluxo."""
    fig, axes = plt.subplots(len(execs), 1, figsize=(11, 3 * len(execs)), sharex=True, sharey=True, squeeze=False)
    for ax, (chave, e) in zip(axes[:, 0], execs.items()):
        df = e["df"]
        segs = np.arange(e["duracao"])
        for fluxo, g in df.groupby("fluxo"):
            perda = 100 * (1 - g.groupby("seg")["recebido"].mean().reindex(segs))
            ax.plot(segs, perda.values, color="#9a9994", lw=0.8, alpha=0.8)
        total = 100 * (1 - df.groupby("seg")["recebido"].mean().reindex(segs))
        ax.plot(segs, total.values, color=COR_EXECUCAO[chave], lw=2, label="Total")
        ax.plot([], [], color="#9a9994", lw=0.8, label="Por fluxo")
        ax.set_ylabel("Perda (%)")
        ax.set_title(ROTULO_EXECUCAO[chave], loc="left", fontsize=10)
        ax.legend(loc="upper left", frameon=False, fontsize=9)
        _estilo(ax, e["meta"])
    axes[-1, 0].set_xlabel("Tempo (s)")
    fig.suptitle("Perda de pacotes", x=0.01, ha="left", fontsize=12)
    _salvar(fig, out_dir, "03_perda.png")


def plot_atraso(execs, out_dir):
    """Atraso fim a fim h1 -> h2: mediana/p99 por segundo e CDF."""
    fig, (ax_t, ax_cdf) = plt.subplots(1, 2, figsize=(13, 4.2), gridspec_kw={"width_ratios": [2.2, 1]})
    for chave, e in execs.items():
        rec = e["df"][e["df"]["recebido"]]
        cor = COR_EXECUCAO[chave]
        por_seg = rec.groupby("seg")["atraso_ms"]
        ax_t.plot(por_seg.median().index, por_seg.median().values, color=cor, lw=2,
                  label=f"{ROTULO_EXECUCAO[chave]} (mediana)")
        ax_t.plot(por_seg.quantile(0.99).index, por_seg.quantile(0.99).values, color=cor, lw=1.2, ls="--",
                  label=f"{ROTULO_EXECUCAO[chave]} (p99)")
        valores = np.sort(rec["atraso_ms"].values)
        ax_cdf.plot(valores, np.linspace(0, 1, len(valores)), color=cor, lw=2, label=ROTULO_EXECUCAO[chave])
    _estilo(ax_t, next(iter(execs.values()))["meta"])
    _estilo(ax_cdf)
    ax_t.set_xlabel("Tempo (s)")
    ax_t.set_ylabel("Atraso (ms)")
    ax_t.legend(frameon=False, fontsize=9)
    ax_cdf.set_xlabel("Atraso (ms)")
    ax_cdf.set_ylabel("Fração dos pacotes")
    ax_cdf.legend(frameon=False, fontsize=9, loc="lower right")
    fig.suptitle("Atraso fim a fim (h1 → h2)", x=0.01, ha="left", fontsize=12)
    _salvar(fig, out_dir, "04_atraso.png")


def plot_int_saltos(execs, out_dir):
    """Diagnóstico do INT: latência no BMv2 e fila de saída, por switch."""
    fig, axes = plt.subplots(2, len(execs), figsize=(6.5 * len(execs), 6.5), sharex=True, sharey="row", squeeze=False)
    for col, (chave, e) in enumerate(execs.items()):
        rec = e["df"][e["df"]["recebido"] & (e["df"]["caminho"] > 0)]
        for sw in SWITCHES:
            if sw in CAMINHOS:
                sub, pos = rec[rec["caminho"] == sw], "meio"
            else:
                sub, pos = rec, f"s{sw}"
            if sub.empty or f"lat_{pos}" not in sub:
                continue
            g = sub.groupby("seg")
            axes[0, col].plot(g[f"lat_{pos}"].mean().index, g[f"lat_{pos}"].mean().values,
                              color=COR_SWITCH[sw], lw=1.5, label=f"s{sw}")
            axes[1, col].plot(g[f"q_{pos}"].max().index, g[f"q_{pos}"].max().values,
                              color=COR_SWITCH[sw], lw=1.5, label=f"s{sw}")
        axes[0, col].set_title(ROTULO_EXECUCAO[chave], loc="left", fontsize=10)
        axes[1, col].set_xlabel("Tempo (s)")
        for row in range(2):
            _estilo(axes[row, col], e["meta"])
    axes[0, 0].set_ylabel("Latência no switch (µs, média)")
    axes[1, 0].set_ylabel("Fila de saída (pacotes, máx.)")
    # Legenda com todos os switches, mesmo que algum não apareça em uma das execuções
    handles = [plt.Line2D([], [], color=COR_SWITCH[sw], lw=1.5) for sw in SWITCHES]
    axes[0, -1].legend(handles, [f"s{sw}" for sw in SWITCHES], loc="upper left",
                       bbox_to_anchor=(1.0, 1.0), frameon=False, fontsize=9)
    fig.suptitle("Telemetria por salto (INT)", x=0.01, ha="left", fontsize=12)
    _salvar(fig, out_dir, "05_int_saltos.png")


# ==============================================================================
# 4. MAIN
# ==============================================================================
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compara execuções sem e com marcação usando INT")
    parser.add_argument("--sem", required=True, help="Diretório da execução sem marcação (/tmp/optimise-lb/<ts>)")
    parser.add_argument("--com", required=True, help="Diretório da execução com marcação")
    parser.add_argument("-o", "--output", default="graphs/comparacao_int", help="Diretório dos gráficos")
    args = parser.parse_args()

    execs = {"sem": carregar_execucao(args.sem), "com": carregar_execucao(args.com)}
    os.makedirs(args.output, exist_ok=True)

    tabela = resumo(execs)
    tabela.to_csv(os.path.join(args.output, "resumo.csv"), index=False)
    with pd.option_context("display.max_columns", None, "display.width", 200, "display.float_format", "{:.2f}".format):
        print("\n" + tabela.set_index("execucao").T.to_string() + "\n")

    print("Gráficos:")
    plot_caminho_por_fluxo(execs, args.output)
    plot_carga_por_caminho(execs, args.output)
    plot_perda(execs, args.output)
    plot_atraso(execs, args.output)
    plot_int_saltos(execs, args.output)
