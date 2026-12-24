from collections import defaultdict
from typing import List, Dict, Any
import networkx as nx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def build_attack_graph(
    packets: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
) -> nx.DiGraph:
    """Build a directed communication graph highlighting flagged source IPs."""
    graph = nx.DiGraph()
    flagged_ips = {a["src_ip"] for a in alerts}

    edge_stats = defaultdict(lambda: {"packets": 0, "ports": set()})
    for pkt in packets:
        src = pkt["src_ip"]
        dst = pkt["dst_ip"]
        edge_stats[(src, dst)]["packets"] += 1
        if pkt["dst_port"] is not None:
            edge_stats[(src, dst)]["ports"].add(pkt["dst_port"])

    for (src, dst), stats in edge_stats.items():
        if src not in graph:
            graph.add_node(src, role="attacker" if src in flagged_ips else "host")
        if dst not in graph:
            graph.add_node(dst, role="target" if src in flagged_ips else "host")

        graph.add_edge(
            src,
            dst,
            packets=stats["packets"],
            unique_ports=len(stats["ports"]),
            suspicious=(src in flagged_ips),
        )

    return graph


def save_attack_graph(
    packets: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    output_path: str = "attack_graph.png",
) -> None:
    """Render and save the provenance attack graph as a PNG image."""
    graph = build_attack_graph(packets, alerts)
    if graph.number_of_nodes() == 0:
        return

    fig, ax = plt.subplots(figsize=(10, 6), dpi=160)
    fig.patch.set_facecolor("#0f172a")
    ax.set_facecolor("#0f172a")

    pos = nx.spring_layout(graph, seed=42, k=1.4)

    node_colors = []
    for _, data in graph.nodes(data=True):
        role = data.get("role", "host")
        if role == "attacker":
            node_colors.append("#ef4444")
        elif role == "target":
            node_colors.append("#f59e0b")
        else:
            node_colors.append("#38bdf8")

    edge_colors = [
        "#ef4444" if data.get("suspicious") else "#64748b"
        for _, _, data in graph.edges(data=True)
    ]

    nx.draw_networkx_nodes(graph, pos, node_color=node_colors, node_size=2200, ax=ax)
    nx.draw_networkx_labels(graph, pos, font_color="#ffffff", font_size=8, font_weight="bold", ax=ax)
    nx.draw_networkx_edges(
        graph,
        pos,
        edge_color=edge_colors,
        width=2.0,
        arrows=True,
        arrowsize=18,
        connectionstyle="arc3,rad=0.08",
        ax=ax,
    )

    edge_labels = {
        (u, v): f"{d['packets']} pkts | {d['unique_ports']} ports"
        for u, v, d in graph.edges(data=True)
    }
    nx.draw_networkx_edge_labels(
        graph,
        pos,
        edge_labels=edge_labels,
        font_color="#e2e8f0",
        font_size=8,
        bbox=dict(facecolor="#1e293b", edgecolor="none", alpha=0.85),
        ax=ax,
    )

    ax.set_title("NetSentinel Attack Provenance Graph", color="#38bdf8", fontsize=14, fontweight="bold", pad=12)
    ax.axis("off")
    plt.tight_layout()
    plt.savefig(output_path, facecolor="#0f172a")
    plt.close(fig)
