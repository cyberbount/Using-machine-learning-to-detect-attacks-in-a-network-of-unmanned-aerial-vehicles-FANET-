import csv
import json
import re
import statistics
import subprocess
import time
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path.home() / "projects/fanet-ids"
STUDY = ROOT / "results/ids-study-v1-20261030-151525-427770"
DATA = STUDY / "extracted-20261030-152356-681364"
SELECTION = DATA / "selection-20261030-152900-511657"
EVALUATION = (
    SELECTION / "test-evaluation-20261030-153808-264727"
)

METHOD = "XGBoost__current_window"
import argparse

parser = argparse.ArgumentParser()
parser.add_argument(
    "--scenario",
    default="s42-r9-a3-flood500",
)
args = parser.parse_args()
SCENARIO = args.scenario

manifest = json.loads((DATA / "input-manifest.json").read_text())
job = next(j for j in manifest if j["name"] == SCENARIO)

bundle = joblib.load(SELECTION / f"{METHOD}.joblib")
model = bundle["model"]
features = bundle["features"]
threshold = float(bundle["probability_threshold"])

trace_path = Path(job["trace"])
if not trace_path.exists():
    raise SystemExit(f"THIẾU TRACE: {trace_path}")

out = ROOT / "results" / (
    "live-demo-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f")
)
out.mkdir()

# Dùng thời điểm của mọi sự kiện để đóng cửa sổ,
# kể cả khi một nguồn không nhận được gói.
event_time_pattern = re.compile(r"^[trd] ([\d.e+-]+) ")

packet_pattern = re.compile(
    r"^r ([\d.e+-]+) "
    r"/NodeList/4/\$ns3::Ipv4L3Protocol/Rx\(1\)"
    r".*?length: (\d+) (10\.1\.1\.\d+) > 10\.1\.1\.5\)"
    r".*?ns3::UdpHeader \(length: \d+ (\d+) > 9000\)"
    r".*?seq=(\d+) time=\+([\d.e+-]+)s"
)

current_second = 5
packets = {source: [] for source in range(1, 5)}
history = {source: [] for source in range(1, 5)}
seen = set()
output_rows = []
timings = []
previous_event_time = -1.0

selected_source = int(job["attacker"]) + 1
attack_start = float(job["attack_start_s"])

# Làm nóng mô hình riêng, không tính vào thời gian demo.
warmup = pd.DataFrame(
    [[0.0] * len(features)], columns=features
)
model.predict_proba(warmup)

def close_window(second):
    feature_start = time.perf_counter()
    rows = []

    for source in range(1, 5):
        values = sorted(packets[source])
        arrivals = [v[0] for v in values]
        sizes = [v[1] for v in values]

        iats = [
            later - earlier
            for earlier, later in zip(arrivals, arrivals[1:])
        ]

        previous = history[source][-3:]

        row = {
            "scenario_id": SCENARIO,
            "source_ip": f"10.1.1.{source}",
            "window_start_s": second,
            "window_end_s": second + 1,
            "rx_packets": len(values),
            "rx_ip_bytes": sum(sizes),
            "mean_ip_packet_bytes": (
                statistics.mean(sizes) if sizes else 0.0
            ),
            "mean_iat_s": (
                statistics.mean(iats) if iats else 0.0
            ),
            "std_iat_s": (
                statistics.pstdev(iats) if iats else 0.0
            ),
            "max_iat_s": max(iats) if iats else 0.0,
            "iat_available": int(bool(iats)),
            "rx_packets_lag1": (
                history[source][-1]
                if len(history[source]) >= 1 else 0
            ),
            "rx_packets_lag2": (
                history[source][-2]
                if len(history[source]) >= 2 else 0
            ),
            "rx_packets_lag3": (
                history[source][-3]
                if len(history[source]) >= 3 else 0
            ),
            "rx_packets_prev3_mean": (
                statistics.mean(previous) if previous else 0.0
            ),
            "history_windows_available": len(previous),
        }
        rows.append(row)

    X = pd.DataFrame(rows)[features]
    feature_ms = 1000 * (time.perf_counter() - feature_start)

    inference_start = time.perf_counter()
    probabilities = model.predict_proba(X)[:, 1]
    predictions = (probabilities >= threshold).astype(int)
    inference_ms = 1000 * (time.perf_counter() - inference_start)

    timings.append({
        "window_end_s": second + 1,
        "feature_ms": feature_ms,
        "inference_ms": inference_ms,
    })

    for source, row, probability, prediction in zip(
        range(1, 5), rows, probabilities, predictions
    ):
        # Ground truth chỉ dùng đánh giá sau dự đoán.
        actual = int(
            bool(job["attack"])
            and source == selected_source
            and second >= attack_start
        )

        row.update({
            "attack_probability": float(probability),
            "prediction": int(prediction),
            "actual": actual,
            "alarm_simulation_time_s": (
                second + 1 if prediction else None
            ),
        })
        output_rows.append(row)

        if source == selected_source or prediction:
            status = "CANH BAO" if prediction else "Normal"
            print(
                f't={second + 1:2d}s'
                f' | {row["source_ip"]}'
                f' | RX={row["rx_packets"]:3d}'
                f' | p_attack={probability:.4f}'
                f' | {status}',
                flush=True,
            )

        history[source].append(row["rx_packets"])
        packets[source].clear()

print("=== DEMO NS-3 VÀ XGBOOST CÓ ĐỒNG BỘ ===")
print("Kịch bản:", SCENARIO)
print("Mô hình:", METHOD)
print("Ngưỡng xác suất:", threshold)
print("Mốc tấn công:", attack_start, "s")
print("NS-3 chờ Python xác nhận tại cuối mỗi cửa sổ.\n")


prefix = out / "simulation"

scenario = (
    "scratch/fanet-udp-live "
    f'--attack={job["attack"]} '
    f'--benignBurst={job["benignBurst"]} '
    f'--attacker={job["attacker"]} '
    f'--seed={job["seed"]} --run={job["run"]} '
    f'--normalInterval={job["normal_interval_s"]:.12g} '
    f'--attackStart={job["attack_start_s"]} '
    f'--burstInterval={job["burst_interval_s"]:.12g} '
    f'--floodInterval={job["flood_interval_s"]:.12g} '
    f"--outputPrefix={prefix}"
)

barriers = []
ack_count = 0

with (out / "ns3-stderr.log").open("w") as errors, \
     (out / "ns3-stdout.log").open("w") as transcript:

    process = subprocess.Popen(
        ["./ns3", "run", scenario],
        cwd=ROOT / "ns-3.45",
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=errors,
        text=True,
        bufsize=1,
    )

    try:
        for line in process.stdout:
            transcript.write(line)

            if line.startswith("@WINDOW_END "):
                end_second = int(line.split()[1])

                if end_second != 6 + ack_count:
                    raise RuntimeError(
                        f"Mốc cửa sổ không đúng: {end_second}"
                    )

                while current_second < end_second:
                    close_window(current_second)
                    current_second += 1

                process.stdin.write(f"ACK {end_second}\n")
                process.stdin.flush()
                ack_count += 1
                continue

            if line.startswith("@ACKED "):
                _, end_second, wait_ms = line.split()
                barriers.append({
                    "window_end_s": int(end_second),
                    "barrier_roundtrip_ms": float(wait_ms),
                })
                continue

            event_match = event_time_pattern.search(line)
            if not event_match:
                continue

            event_time = float(event_match.group(1))

            if event_time < previous_event_time:
                raise RuntimeError(
                    "Trace không theo thứ tự thời gian."
                )
            previous_event_time = event_time

            # Giữ cách phân cửa sổ theo timestamp ASCII
            # giống hệt bộ trích xuất đã kiểm tra.
            while (
                current_second < 25
                and event_time >= current_second + 1
            ):
                close_window(current_second)
                current_second += 1

            # Tiếp tục đọc để nhận mốc đồng bộ cuối,
            # không kết thúc tiến trình ở giây 25.
            if current_second >= 25:
                continue

            match = packet_pattern.search(line)
            if not match:
                continue

            received, size, src, port, seq, sent = match.groups()
            received = float(received)

            if not 5 <= received < 25:
                continue

            source = int(src.rsplit(".", 1)[1])
            if source not in packets:
                raise RuntimeError(
                    f"Nguồn không hợp lệ: {src}"
                )

            key = (src, port, seq, sent)
            if key in seen:
                continue
            seen.add(key)

            packets[source].append((received, int(size)))

        return_code = process.wait(timeout=30)

        if return_code != 0:
            raise RuntimeError(
                f"NS-3 trả mã lỗi {return_code}; "
                f'xem {out / "ns3-stderr.log"}'
            )

        if ack_count != 20 or len(barriers) != 20:
            raise RuntimeError(
                f"Chưa đủ điểm đồng bộ: "
                f"ACK={ack_count}, phản hồi={len(barriers)}"
            )

    finally:
        if process.poll() is None:
            process.kill()
            process.wait()

pd.DataFrame(barriers).to_csv(
    out / "barrier-roundtrip-times.csv", index=False
)

print(f"\nĐiểm đồng bộ đã hoàn thành: {ack_count}/20")
print(
    "Trung vị thời gian chờ ACK tại NS-3:",
    round(
        statistics.median(
            item["barrier_roundtrip_ms"] for item in barriers
        ),
        4,
    ),
    "ms",
)

# Nếu trace kết thúc sớm, các cửa sổ còn lại vẫn được xuất.
while current_second < 25:
    close_window(current_second)
    current_second += 1

result = pd.DataFrame(output_rows)
timing_frame = pd.DataFrame(timings)

result.to_csv(out / "replay-predictions.csv", index=False)
timing_frame.to_csv(out / "window-processing-times.csv", index=False)

# Kiểm tra lại với bộ đặc trưng và dự đoán đã chốt.
keys = ["scenario_id", "source_ip", "window_start_s", "window_end_s"]

offline_features = pd.read_csv(DATA / "test.csv")
offline_features = offline_features[
    offline_features["scenario_id"] == SCENARIO
]

checked_features = result.merge(
    offline_features[keys + features],
    on=keys,
    suffixes=("_replay", "_offline"),
    validate="one_to_one",
)

if len(result) != 80 or len(checked_features) != 80:
    raise RuntimeError("Số cửa sổ không đúng 80.")

for feature in features:
    if not np.allclose(
        checked_features[f"{feature}_replay"],
        checked_features[f"{feature}_offline"],
        rtol=1e-9,
        atol=1e-12,
    ):
        raise RuntimeError(f"Đặc trưng không khớp: {feature}")

offline_predictions = pd.read_csv(
    EVALUATION / "test-predictions.csv"
)
offline_predictions = offline_predictions[
    offline_predictions["scenario_id"] == SCENARIO
]

checked = result.merge(
    offline_predictions[keys + [METHOD]],
    on=keys,
    validate="one_to_one",
)

different = int(
    (checked["prediction"] != checked[METHOD]).sum()
)

if len(checked) != 80 or different:
    raise RuntimeError(
        f"Dự đoán không khớp: {different} cửa sổ."
    )

attack_source_ip = f"10.1.1.{selected_source}"
alarms = result[
    (result["source_ip"] == attack_source_ip)
    & (result["window_start_s"] >= attack_start)
    & (result["prediction"] == 1)
]

false_positives = int(
    ((result["actual"] == 0) & (result["prediction"] == 1)).sum()
)

print("\n=== KẾT QUẢ KIỂM TRA DEMO ===")
print("Số cửa sổ:", len(result))
print("Đặc trưng khớp bộ trích xuất ngoại tuyến: CÓ")
print("Dự đoán khác kết quả đã lưu:", different)
print("Số cửa sổ báo nhầm:", false_positives)

if alarms.empty:
    print("Không phát hiện lượt tấn công.")
else:
    first_alarm = float(alarms["window_end_s"].min())
    print("Cảnh báo tấn công đầu tiên:", first_alarm, "s")
    print(
        "Thời gian phát hiện mô phỏng:",
        first_alarm - attack_start, "s"
    )

print(
    "Trung vị thời gian tạo đặc trưng cho 4 nguồn:",
    round(timing_frame["feature_ms"].median(), 4), "ms"
)
print(
    "Trung vị thời gian suy luận cho 4 nguồn:",
    round(timing_frame["inference_ms"].median(), 4), "ms"
)
print("Thư mục kết quả:", out)
print("PASS: NS-3 và Python đồng bộ; dự đoán khớp ngoại tuyến.")
