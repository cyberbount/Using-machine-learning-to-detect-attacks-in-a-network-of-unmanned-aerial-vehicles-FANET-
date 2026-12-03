"""TCP Socket ML IDS Server for NS-3 FANET live simulation.

Listens on a TCP port for NDJSON window summaries emitted by NS-3
(`LT_Normal_LiveSocket` / `LT_Attack_UDPFlood_LiveSocket`), scores each UAV
using the 7 `current_window` features, tracks K=3 Alert-Confirm streaks, and
sends real-time JSON verdicts back over the same TCP socket.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import socket
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_XGB_BUNDLE = (
    REPO_ROOT
    / "AI-Research-Knowledge/RESEARCH_MEMORY/experiments/EXP-005_holdout_validation/models_ns348/XGBoost__current_window_ns348.joblib"
)
TRAIN_CSV = REPO_ROOT / "IDS/03_Minh_chung/04_Du_lieu_va_cau_hinh/train.csv"
FEATURES_7 = [
    "rx_packets",
    "rx_ip_bytes",
    "mean_ip_packet_bytes",
    "mean_iat_s",
    "std_iat_s",
    "max_iat_s",
    "iat_available",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_or_train_model(model_name: str, bundle_path: Path):
    """Load pre-trained XGBoost bundle or fit requested baseline on train.csv."""
    if model_name == "xgboost" and bundle_path.exists():
        bundle = joblib.load(bundle_path)
        return (
            bundle["model"],
            list(bundle["features"]),
            float(bundle["probability_threshold"]),
            bundle_path.name,
        )

    df = pd.read_csv(TRAIN_CSV)
    X_train = df[FEATURES_7]
    y_train = (df["label"] != "Normal").astype(int).to_numpy()

    if model_name == "xgboost":
        from xgboost import XGBClassifier

        clf = XGBClassifier(
            max_depth=3,
            n_estimators=100,
            learning_rate=0.1,
            random_state=42,
            eval_metric="logloss",
        )
        source_name = "XGBoost_retrained_seed42"
    elif model_name == "rf":
        from sklearn.ensemble import RandomForestClassifier

        clf = RandomForestClassifier(n_estimators=30, max_depth=6, random_state=42)
        source_name = "RandomForest_n30_d6_seed42"
    elif model_name == "lgbm":
        from lightgbm import LGBMClassifier

        clf = LGBMClassifier(num_leaves=7, random_state=42, verbose=-1)
        source_name = "LightGBM_leaves7_seed42"
    elif model_name == "pdt":
        from sklearn.tree import DecisionTreeClassifier

        clf = DecisionTreeClassifier(ccp_alpha=4.6e-5, random_state=42)
        source_name = "PDT_ccp4.6e-5_seed42"
    else:
        raise ValueError(f"Unsupported model: {model_name}")

    clf.fit(X_train, y_train)
    return clf, FEATURES_7, 0.3, source_name


def handle_connection(
    conn: socket.socket,
    addr: tuple[str, int],
    model,
    features: list[str],
    threshold: float,
    model_label: str,
    out_dir: Path,
    confirm_k: int,
) -> dict:
    """Process one NS-3 simulation session over an open TCP connection."""
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    rfile = conn.makefile("r", encoding="utf-8", newline="\n")
    wfile = conn.makefile("w", encoding="utf-8", newline="\n")

    meta: dict = {}
    streaks: dict[int, int] = {}
    records: list[dict] = []
    infer_times_ms: list[float] = []
    scenario_name = "unknown"

    print(f"\n[ML SERVER] Connected from NS-3 client {addr[0]}:{addr[1]}", flush=True)

    for raw in rfile:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        mtype = msg.get("type")

        if mtype == "hello":
            meta = msg
            scenario_name = msg.get("scenario", "unknown")
            print(
                f"[ML SERVER] Session: {scenario_name} | class={msg.get('class_label')} "
                f"| n_uavs={msg.get('n_uavs')} | attack_start={msg.get('attack_start_s')}s "
                f"| model={model_label}",
                flush=True,
            )
            ack = {
                "type": "hello_ack",
                "model": model_label,
                "threshold": threshold,
                "confirm_k": confirm_k,
            }
            wfile.write(json.dumps(ack) + "\n")
            wfile.flush()

        elif mtype == "window":
            w_start = int(msg["window_start_s"])
            w_end = int(msg["window_end_s"])
            sources = msg["sources"]
            if not sources:
                continue

            X = pd.DataFrame(sources)[features]
            t0 = time.perf_counter()
            probs = model.predict_proba(X)[:, 1]
            infer_ms = (time.perf_counter() - t0) * 1000.0
            infer_times_ms.append(infer_ms)

            preds = (probs >= threshold).astype(int)
            results = []
            attacker_id = int(meta.get("attacker_id", -1))
            attack_start_s = float(meta.get("attack_start_s", 999.0))

            for src, prob, pred in zip(sources, probs, preds):
                uid = int(src["uav_id"])
                p_val = float(prob)
                p_int = int(pred)
                streaks[uid] = (streaks.get(uid, 0) + 1) if p_int == 1 else 0
                confirmed = int(streaks[uid] >= confirm_k)

                actual = int(
                    attacker_id >= 0 and uid == attacker_id and w_start >= attack_start_s
                )
                tx = int(src.get("tx_packets", 0))
                rx = int(src["rx_packets"])
                drops = int(src.get("mac_drops", 0))
                delay_ms = float(src.get("mean_delay_ms", 0.0))
                energy_j = float(src.get("energy_j", 0.0))

                records.append(
                    {
                        "scenario": scenario_name,
                        "window_start_s": w_start,
                        "window_end_s": w_end,
                        "uav_id": uid,
                        "source_ip": src["source_ip"],
                        "rx_packets": rx,
                        "rx_ip_bytes": int(src["rx_ip_bytes"]),
                        "mean_ip_packet_bytes": float(src["mean_ip_packet_bytes"]),
                        "mean_iat_s": float(src["mean_iat_s"]),
                        "std_iat_s": float(src["std_iat_s"]),
                        "max_iat_s": float(src["max_iat_s"]),
                        "iat_available": int(src["iat_available"]),
                        "tx_packets": tx,
                        "mac_drops": drops,
                        "mean_delay_ms": delay_ms,
                        "energy_j": energy_j,
                        "p_attack": p_val,
                        "pred": p_int,
                        "streak": streaks[uid],
                        "confirmed": confirmed,
                        "actual": actual,
                        "inference_ms": infer_ms,
                    }
                )
                results.append(
                    {
                        "uav_id": uid,
                        "source_ip": src["source_ip"],
                        "p_attack": round(p_val, 6),
                        "pred": p_int,
                        "streak": streaks[uid],
                        "confirmed": confirmed,
                    }
                )

                if p_int == 1 or drops > 0 or uid == 0:
                    tag = (
                        "CONFIRMED DoS!"
                        if confirmed
                        else ("SUSPECT (K=1)" if p_int else ("CONGESTED" if drops > 0 else "Normal"))
                    )
                    print(
                        f"  [RECV <- NS-3 {addr[0]} | t={w_end:2d}s] UAV-{uid} ({src['source_ip']}) "
                        f"| rx={rx:4d} bytes={int(src['rx_ip_bytes']):6d} iat={float(src['mean_iat_s']):.5f}s "
                        f"drop={drops:3d} -> [ML] p={p_val:.4f} | SEND: {tag}",
                        flush=True,
                    )

            reply = {
                "type": "prediction",
                "window_end_s": w_end,
                "inference_ms": round(infer_ms, 4),
                "results": results,
            }
            wfile.write(json.dumps(reply) + "\n")
            wfile.flush()

        elif mtype == "bye":
            break

    if not records:
        print(f"[ML SERVER] Probe/empty connection from {addr[0]}:{addr[1]} ignored.", flush=True)
        return {}

    out_dir.mkdir(parents=True, exist_ok=True)
    df_out = pd.DataFrame(records)
    pred_csv = out_dir / f"{scenario_name}_socket_predictions.csv"
    df_out.to_csv(pred_csv, index=False)

    pre_attack_fp = int(((df_out["actual"] == 0) & (df_out["pred"] == 1)).sum()) if len(df_out) else 0
    k3_fp = int(((df_out["actual"] == 0) & (df_out["confirmed"] == 1)).sum()) if len(df_out) else 0
    tp_k1 = int(((df_out["actual"] == 1) & (df_out["pred"] == 1)).sum()) if len(df_out) else 0
    attack_total = int((df_out["actual"] == 1).sum()) if len(df_out) else 0
    k1_alarms = df_out[(df_out["actual"] == 1) & (df_out["pred"] == 1)]
    k3_alarms = df_out[(df_out["actual"] == 1) & (df_out["confirmed"] == 1)]

    summary = {
        "scenario": scenario_name,
        "class_label": meta.get("class_label", "unknown"),
        "seed": meta.get("seed"),
        "run": meta.get("run"),
        "model": model_label,
        "threshold": threshold,
        "confirm_k": confirm_k,
        "windows_scored": len(df_out),
        "attack_windows_total": attack_total,
        "tp_k1": tp_k1,
        "fp_k1": pre_attack_fp,
        "fp_k3": k3_fp,
        "first_k1_alarm_s": float(k1_alarms["window_end_s"].min()) if not k1_alarms.empty else None,
        "first_k3_alarm_s": float(k3_alarms["window_end_s"].min()) if not k3_alarms.empty else None,
        "median_inference_ms": round(statistics.median(infer_times_ms), 4) if infer_times_ms else 0.0,
        "predictions_csv": str(pred_csv),
        "predictions_sha256": sha256_file(pred_csv),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    summary_path = out_dir / f"{scenario_name}_socket_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(
        f"[ML SERVER] Finished {scenario_name}: windows={summary['windows_scored']} "
        f"| TP(K1)={tp_k1}/{attack_total} | FP(K1)={pre_attack_fp} | FP(K3)={k3_fp} "
        f"| median_infer={summary['median_inference_ms']} ms\n"
        f"[ML SERVER] Saved: {pred_csv}",
        flush=True,
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="ML TCP Socket Server for NS-3 FANET")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5555)
    parser.add_argument("--model", default="xgboost", choices=["xgboost", "rf", "lgbm", "pdt"])
    parser.add_argument("--bundle", type=Path, default=DEFAULT_XGB_BUNDLE)
    parser.add_argument("--out-dir", type=Path, default=REPO_ROOT / "ns3_scenarios/live_socket_runs")
    parser.add_argument("--confirm-k", type=int, default=3)
    parser.add_argument("--max-sessions", type=int, default=0, help="0 = run forever")
    parser.add_argument("--hold", action="store_true", help="Keep console open after max-sessions")
    args = parser.parse_args()

    if sys.platform == "win32":
        ctypes.windll.kernel32.SetConsoleTitleW(
            f"[ML IDS SERVER] Listening TCP {args.host}:{args.port} ({args.model.upper()})"
        )

    model, features, threshold, model_label = load_or_train_model(args.model, args.bundle)
    # Warm-up inference outside session latency
    warmup_df = pd.DataFrame([[0.0] * len(features)], columns=features)
    model.predict_proba(warmup_df)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(4)
    print(
        "\n============================================================\n"
        f"[ML IDS SERVER] Model   : {model_label}\n"
        f"[ML IDS SERVER] Features: {', '.join(features)}\n"
        f"[ML IDS SERVER] TCP Port: {args.host}:{args.port} | Alert-Confirm K={args.confirm_k}\n"
        "[ML IDS SERVER] Status  : DANG LANG NGHE (Waiting for live packets from NS-3...)\n"
        "============================================================",
        flush=True,
    )

    sessions = 0
    try:
        while args.max_sessions == 0 or sessions < args.max_sessions:
            conn, addr = srv.accept()
            with conn:
                res = handle_connection(
                    conn,
                    addr,
                    model,
                    features,
                    threshold,
                    model_label,
                    args.out_dir,
                    args.confirm_k,
                )
            if res:
                sessions += 1
    finally:
        srv.close()

    if args.hold:
        try:
            input("\n[ML IDS SERVER] Session done. Press Enter to close this ML Server window...")
        except EOFError:
            pass


if __name__ == "__main__":
    main()
