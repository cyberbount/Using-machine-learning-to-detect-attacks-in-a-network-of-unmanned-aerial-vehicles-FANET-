"""TCP inference server for NS-3 FANET 1s window telemetry."""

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


def load_model(model_name: str, bundle_path: Path):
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
        label = "XGBoost_retrained_seed42"
    elif model_name == "rf":
        from sklearn.ensemble import RandomForestClassifier

        clf = RandomForestClassifier(n_estimators=30, max_depth=6, random_state=42)
        label = "RandomForest_n30_d6_seed42"
    elif model_name == "lgbm":
        from lightgbm import LGBMClassifier

        clf = LGBMClassifier(num_leaves=7, random_state=42, verbose=-1)
        label = "LightGBM_leaves7_seed42"
    elif model_name == "pdt":
        from sklearn.tree import DecisionTreeClassifier

        clf = DecisionTreeClassifier(ccp_alpha=4.6e-5, random_state=42)
        label = "PDT_ccp4.6e-5_seed42"
    else:
        raise ValueError(f"Unsupported model: {model_name}")

    clf.fit(X_train, y_train)
    return clf, FEATURES_7, 0.3, label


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
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    rfile = conn.makefile("r", encoding="utf-8", newline="\n")
    wfile = conn.makefile("w", encoding="utf-8", newline="\n")

    meta: dict = {}
    streaks: dict[int, int] = {}
    records: list[dict] = []
    infer_ms_list: list[float] = []
    scenario_name = "unknown"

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
                f"[ids] session={scenario_name} from={addr[0]}:{addr[1]} "
                f"class=\"{msg.get('class_label')}\" uavs={msg.get('n_uavs')} "
                f"attack_start={msg.get('attack_start_s')}s",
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
            infer_ms_list.append(infer_ms)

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
                    verdict = (
                        "CONFIRMED"
                        if confirmed
                        else ("SUSPECT" if p_int else ("CONGESTED" if drops > 0 else "Normal"))
                    )
                    print(
                        f"[ids] t={w_end:2d}s uav={uid} ({src['source_ip']}) "
                        f"rx={rx:4d} drop={drops:3d} iat={float(src['mean_iat_s']):.5f}s "
                        f"p={p_val:.4f} verdict={verdict}",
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
        return {}

    out_dir.mkdir(parents=True, exist_ok=True)
    df_out = pd.DataFrame(records)
    pred_csv = out_dir / f"{scenario_name}_predictions.csv"
    df_out.to_csv(pred_csv, index=False)

    fp_k1 = int(((df_out["actual"] == 0) & (df_out["pred"] == 1)).sum())
    fp_k3 = int(((df_out["actual"] == 0) & (df_out["confirmed"] == 1)).sum())
    tp_k1 = int(((df_out["actual"] == 1) & (df_out["pred"] == 1)).sum())
    attack_total = int((df_out["actual"] == 1).sum())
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
        "fp_k1": fp_k1,
        "fp_k3": fp_k3,
        "first_k1_alarm_s": float(k1_alarms["window_end_s"].min()) if not k1_alarms.empty else None,
        "first_k3_alarm_s": float(k3_alarms["window_end_s"].min()) if not k3_alarms.empty else None,
        "median_inference_ms": round(statistics.median(infer_ms_list), 4) if infer_ms_list else 0.0,
        "predictions_csv": str(pred_csv),
        "predictions_sha256": sha256_file(pred_csv),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    summary_path = out_dir / f"{scenario_name}_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(
        f"[ids] done scenario={scenario_name} windows={summary['windows_scored']} "
        f"tp_k1={tp_k1}/{attack_total} fp_k1={fp_k1} fp_k3={fp_k3} "
        f"median_ms={summary['median_inference_ms']}",
        flush=True,
    )
    print(f"[ids] saved {pred_csv}", flush=True)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="TCP IDS inference server for NS-3 FANET")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5555)
    parser.add_argument("--model", default="xgboost", choices=["xgboost", "rf", "lgbm", "pdt"])
    parser.add_argument("--bundle", type=Path, default=DEFAULT_XGB_BUNDLE)
    parser.add_argument("--out-dir", type=Path, default=REPO_ROOT / "ns3_scenarios/live_socket_runs")
    parser.add_argument("--confirm-k", type=int, default=3)
    parser.add_argument("--max-sessions", type=int, default=0)
    parser.add_argument("--hold", action="store_true")
    args = parser.parse_args()

    if sys.platform == "win32":
        ctypes.windll.kernel32.SetConsoleTitleW(
            f"FANET IDS Server - {args.host}:{args.port} ({args.model})"
        )

    model, features, threshold, model_label = load_model(args.model, args.bundle)
    model.predict_proba(pd.DataFrame([[0.0] * len(features)], columns=features))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(4)
    print(
        f"[ids] listening={args.host}:{args.port} model={model_label} k={args.confirm_k}",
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
            input("\nPress Enter to close...")
        except EOFError:
            pass


if __name__ == "__main__":
    main()
