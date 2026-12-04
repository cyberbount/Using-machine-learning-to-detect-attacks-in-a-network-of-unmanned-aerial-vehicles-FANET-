# Phát hiện tấn công mạng FANET bằng Học máy (NS-3 + Machine Learning + NetAnim Live)

> **Đề tài NCKH Sinh viên ICTU — Mã số: `S2026-07-50`**  
> Khoa Công nghệ Thông tin, Trường Đại học Công nghệ Thông tin và Truyền thông – Đại học Thái Nguyên

Kho mã nguồn này lưu trữ toàn bộ kịch bản mô phỏng mạng bay tự tổ chức **FANET** (*Flying Ad-hoc Network*) trên **NS-3**, bộ dữ liệu & pipeline huấn luyện **Machine Learning** (`XGBoost`, `Pruned Decision Tree`, `LightGBM`, `Random Forest`…), gói minh chứng báo cáo tổng kết và hệ thống mô phỏng **thời gian thực** kết nối **NS-3 ↔ ML Server ↔ NetAnim GUI**.

---

## 1. Hệ thống giải quyết bài toán gì và hoạt động ra sao?

Trong mạng FANET, các UAV trao đổi dữ liệu qua kênh vô tuyến dùng chung (`IEEE 802.11a 6 Mbps`, định tuyến `AODV`), dễ bị tổn thương bởi tấn công làm ngập (`UDP Flood`, `TCP SYN Flood`) hoặc tấn công định tuyến (`Blackhole`, `Grayhole`, `Wormhole`, `Sybil`).

Thay vì đặt mô hình học máy nặng trên từng UAV (gây hao pin và CPU), hệ thống thiết kế theo **kiến trúc tập trung**:
1. **Tại UAV / Trạm thu (`Sink`):** Thu thập thống kê gói tin theo từng cửa sổ **`1 giây`** (chỉ tốn băng thông truyền về server khoảng **`0,44 KB/s/UAV`**) và **loại bỏ hoàn toàn IP, cổng nguồn hay nhãn kịch bản** khỏi đầu vào mô hình để tránh học vẹt.
2. **Tại máy chủ Python (`ids_server.py`):** Nạp mô hình phân loại (`XGBoost`) chấm điểm **7 đặc trưng cửa sổ** của từng UAV theo thời gian thực (`~1–4 ms/cửa sổ`).
3. **Tầng hậu kiểm `Alert–Confirm (K=3)`:** Một cửa sổ vượt ngưỡng xác suất `p >= 0.3` mới dừng ở mức cảnh báo tạm (`SUSPECT`). Hệ thống chỉ chốt báo động **`CONFIRMED`** khi một UAV bất thường liên tiếp **`3` cửa sổ (`3s`)**, giúp triệt tiêu báo động giả khi lưu lượng hợp lệ đột tăng ngắn hạn (`BenignBurst`).

### Kiến trúc chạy Demo Live (`LT_FANET_LiveSim`)

```text
+-------------------------------------------------------------------+
|  Windows Host (.venv Python)                                      |
|  ids_server.py  <--- TCP :5555 (NDJSON 7 đặc trưng / 1 giây) ---> |
|  • Dự đoán bằng XGBoost (XGBoost__current_window_ns348.joblib)    |
|  • Xác nhận Alert–Confirm (K=3) & xuất CSV/JSON summary           |
+-------------------------------------------------------------------+
                         ^                     |
         JSON 1s window  |                     | JSON verdict (Normal/SUSPECT/CONFIRMED)
                         |                     v
+-------------------------------------------------------------------+
|  WSL2 Ubuntu (NS-3 Simulator — 5 đến 20 UAV, Gauss-Markov 3D)     |
|  LT_Normal_Live  /  LT_Attack_UDPFlood_Live  (--realtime=1)       |
|  • Warm-up: 1–4s (port 9001, bỏ qua) | Dữ liệu: 5–25s (port 9000) |
+-------------------------------------------------------------------+
                         |
       Tick 0.2s + màu   |  TCP 127.0.0.1:5655 (--live-port)
       trạng thái ML     v
+-------------------------------------------------------------------+
|  NetAnim Live GUI (WSLg)                                          |
|  • Vẽ UAV bay 3D, tia truyền gói, vòng sóng RF thời gian thực     |
|  • Đổi màu: Xanh (Normal) / Cam (Nghẽn) / Vàng (Nghi) / Đỏ (DoS)  |
+-------------------------------------------------------------------+
```

---

## 2. Cấu trúc kho mã nguồn

| Thư mục / Tệp | Vai trò thực tế | Bạn nên mở khi nào? |
| :--- | :--- | :--- |
| **[`LT_FANET_LiveSim/`](./LT_FANET_LiveSim/)** | **Gói thực thi Live độc lập (`1,72 MB`)**: gồm `ids_server.py`, `run_fanet_demo.py`, 3 tệp NS-3 live, model tương thích `xgboost 3.4.1`, `data/train.csv`, và 5 tệp vá C++/Qt5 cho NetAnim `--live-port`. | Muốn cài đặt từ đầu trên máy mới để **chạy thử demo trực quan live** giữa NS-3 + ML + NetAnim. |
| **[`IDS/`](./IDS/)** | **Gói minh chứng tổng kết nộp Hội đồng (`57,27 MB`)**: chứa `00_Bao_cao/Bao_cao_Cuoi.docx`, dữ liệu `01_Du_lieu/` (`UAVIDS-2025` + `challenge_v1`), `02_Notebook/`, `03_Minh_chung/` (200 lượt NS-3 gốc), `04_Ket_qua/` (`EXP-003..008`) và `05_Ma_nguon_NS3/`. | Muốn **tra cứu báo cáo tổng kết, bộ dữ liệu chuẩn, bảng số liệu thí nghiệm** và kiểm tra mã băm `SHA256SUMS.txt`. |
| **[`ns3_scenarios/LT_kich_ban/`](./ns3_scenarios/LT_kich_ban/)** | Bộ mã nguồn NS-3 đầy đủ gồm **14 kịch bản tĩnh** (`Normal`, `UDPFlood`, `TCPSYN`, `Blackhole`, `Grayhole`, `Wormhole`, `Sybil` xuất CSV 23 cột schema `UAVIDS-2025`) + **3 tệp Live** (`LT_LiveCommon.h`, `LT_*_Live.cc`). | Muốn **biên dịch và chạy lại từng loại tấn công riêng lẻ** trên NS-3 để sinh file CSV/PCAP/XML. |
| **[`FANET_IDS_Notebook.ipynb`](./FANET_IDS_Notebook.ipynb)** | Notebook huấn luyện & đánh giá đa lớp trên `UAVIDS-2025` (pipeline 16 đặc trưng chống rò rỉ dữ liệu + stress-test `challenge_v1`). | Muốn xem hoặc chạy lại toàn bộ bước tiền xử lý và benchmark 7 thuật toán ML. |
| **[`AI-Research-Knowledge/`](./AI-Research-Knowledge/)** | Hồ sơ ghi chép thực nghiệm, nhật ký quyết định thiết kế (`DECISIONS.md`) và các script tái lập `EXP-001..012`. | Muốn đối soát nguồn gốc từng con số, mã hash và quy trình nghiên cứu. |

---

## 3. Dữ liệu, Kịch bản mô phỏng & Đặc trưng học máy

Nghiên cứu sử dụng hai trục dữ liệu bổ trợ cho nhau (không trộn lẫn trong huấn luyện do khác phiên bản NS-3 và chuẩn Wi-Fi):

| Trục dữ liệu | Cấu hình sinh & quy mô | Tiền xử lý & Đặc trưng đầu vào |
| :--- | :--- | :--- |
| **Trục A — Benchmark đa lớp (`UAVIDS-2025`)** | `122.171` luồng × `23` trường, 5 nhãn (`Normal`, `Blackhole`, `Wormhole`, `Sybil`, `Flooding`), sinh từ NS-3.24 / `802.11ac`. | Loại `FlowID`, `Protocol`, `DstPort`, 3 cột rate trùng lặp (`\|r\| >= 0.999`); `freq-encoding` (`SrcAddr`/`DstAddr`) fit trên Train; `log1p` (10 cột lệch mạnh); `RobustScaler` fit trên Train → **`16` đặc trưng**, chia `80/20` (`seed 42`). |
| **Trục B — Chuỗi thời gian NS-3 tự sinh (`1s window`)** | Mạng `5` UAV (`UAV-4` là `Sink`), `IEEE 802.11a 6 Mbps`, `AODV`. Warm-up port `9001` (`1–4s`), đo đạc port `9000` (`5–25s`). Gồm `200` lượt offline (`16.000` cửa sổ, chia theo `run 1–6 / 7–8 / 9–10`) + kịch bản chạy Live. | Gom gói theo `(nguồn, 1s)` tại `Sink` thành **`7` đặc trưng**: `rx_packets`, `rx_ip_bytes`, `mean_ip_packet_bytes`, `mean_iat_s`, `std_iat_s`, `max_iat_s`, `iat_available`. |

### Các kịch bản tấn công trong hệ thống
- **Chạy Live & Kiểm chứng thời gian thực (`LT_FANET_LiveSim/ns3/`):**
  - `LT_Normal_Live.cc`: Lưu lượng nền sạch (`50 pps`, gói `512 B`).
  - `LT_Attack_UDPFlood_Live.cc`: Giai đoạn `5–10s` chạy nền, từ `t=10s` nút tấn công (`UAV-0` / `10.1.1.1`) xả UDP Flood (`2500 pps` về `Sink`) gây rớt gói hàng đợi MAC và nghẽn dây chuyền sang các UAV khác.
- **Bộ 14 kịch bản tĩnh (`ns3_scenarios/LT_kich_ban/`):**
  - *Nền & Bẫy báo động giả:* `Baseline` (`N-01`), `VideoStream` (`N-02`), `BenignBurst` (`N-03`).
  - *Làm ngập (Flooding):* `UDPFlood_Single` (`F-01`), `UDPFlood_DDoS` (`F-02`), `UDPFlood_Pulsing` (`F-03`), `TCP SYN` (4 biến thể, chọn `HalfOpen`).
  - *Tấn công định tuyến:* `Blackhole_Full` (`B-01`, giả mạo seq `0x7FFFFFFF`), `Grayhole_Selective` (`B-02`, drop 50%), `Wormhole_Tunnel` (`W-01`, kênh hầm ngoài băng 54 Mbps), `Sybil_SpoofIP` (`S-01`).

---

## 4. Kết quả thực nghiệm chính

| Hạng mục đánh giá | Kết quả nổi bật (trích xuất từ [`IDS/04_Ket_qua/`](./IDS/04_Ket_qua/)) |
| :--- | :--- |
| **Benchmark 7 mô hình + PDT trên `UAVIDS-2025`** (`24.435` mẫu test, `EXP-008` / `EXP-007`) | • **LightGBM:** Accuracy `96,45%`, Macro-F1 `96,66%`, FAR `0,3247%` (nhạy seed hơn XGBoost)<br>• **XGBoost:** Accuracy `96,44%`, Macro-F1 `96,66%`, FAR `0,3820%` (ổn định nhất qua confirmation seed `2026`)<br>• **Pruned Decision Tree (`PDT`, `α* = 4,6e-5`):** giảm **`92,9%`** số nút (`6.401 → 455` nút, `48 KB`), Accuracy `95,78%`, Macro-F1 `96,01%`, FAR `0,5922%` |
| **Phát hiện 1s trên dữ liệu NS-3 tự sinh** (`3.200` cửa sổ test + hold-out `EXP-005` `15.760` cửa sổ) | • **Test (`K=1`, ngưỡng `0,3`):** Accuracy `99,00%`, Macro-F1 `96,60%`, FAR `1,0811%`, phát hiện `16/16` sự kiện (ngang luật ngưỡng ở mức cửa sổ 1s — toàn bộ 32 FP rơi vào `BenignBurst`).<br>• **Hold-out (`197` kịch bản chưa quan sát):** DR `100%` (`1.165/1.165` cửa sổ), FAR `1,1922%`, phát hiện `77/77` sự kiện. |
| **Hiệu quả tầng `Alert–Confirm (K=3)`** (`EXP-004` & `EXP-005`) | • Giảm FAR trên tập test từ **`1,0811% → 0,0000%`** (`16/16` sự kiện, trễ `3s`).<br>• Giảm FAR trên hold-out từ **`1,1922% → 0,0411%`** (`77/77` sự kiện, trễ `3s`). |
| **Thăm dò chéo sang TCP SYN (`EXP-006`)** | Model huấn luyện trên UDP Flood phát hiện `40/40` sự kiện TCP SYN `HalfOpen` ở `FAR = 0%`. |
| **Chi phí chạy Live** | Băng thông cảm biến `~0,44 KB/s/UAV`; độ trễ suy luận & giao tiếp phía server trung vị **`~4,5 ms/cửa sổ`**. |

---

## 5. Hướng dẫn chạy nhanh (Quick Start)

> Để cài đặt từ con số 0 (Python `.venv`, WSL2/WSLg, biên dịch NS-3 và áp bản vá NetAnim `--live-port`), xem hướng dẫn từng bước tại **[`LT_FANET_LiveSim/README.md`](./LT_FANET_LiveSim/README.md)**.

### Chạy Demo Live (Windows PowerShell + WSL2 Ubuntu đã cài NS-3 & NetAnim)

```powershell
# 1. Tạo & kích hoạt môi trường Python đúng phiên bản thư viện
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r LT_FANET_LiveSim\requirements.txt

# 2. Khởi động trọn bộ (ML Server -> NetAnim GUI -> NS-3 1.0x realtime) với kịch bản DoS
python LT_FANET_LiveSim\run_fanet_demo.py --scenario dos --distro Ubuntu-24.04

# Hoặc chạy lần lượt Normal và DoS ở chế độ batch rồi tự mở NetAnim phát lại:
python LT_FANET_LiveSim\run_fanet_demo.py --scenario both --mode replay --distro Ubuntu-24.04
```

### Chạy lại Notebook phân tích & benchmark trên `UAVIDS-2025`

Mở [`FANET_IDS_Notebook.ipynb`](./FANET_IDS_Notebook.ipynb) (hoặc các bản trong [`IDS/02_Notebook/`](./IDS/02_Notebook/)), chọn kernel từ `.venv` đã cài [`LT_FANET_LiveSim/requirements.txt`](./LT_FANET_LiveSim/requirements.txt) và chọn **Run All**.

---

## 6. Nhóm nghiên cứu

- **Chủ nhiệm đề tài:** Lê Thị Minh Huệ
- **Thành viên tham gia:** Vũ Ngọc Thiện, Trần Đặng Công Tâm
- **Giảng viên hướng dẫn:** ThS. Đỗ Đình Lực *(Bộ môn Mạng & An toàn thông tin, Khoa CNTT — ICTU)*
