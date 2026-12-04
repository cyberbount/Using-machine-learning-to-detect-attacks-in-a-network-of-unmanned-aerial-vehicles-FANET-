# LT_FANET_LiveSim — Bộ mô phỏng FANET NS-3 + Phát hiện tấn công DoS theo thời gian thực + NetAnim Live

Thư mục này đóng gói độc lập toàn bộ mã nguồn, mô hình học máy, dữ liệu huấn luyện và kịch bản mô phỏng để các thành viên trong nhóm nghiên cứu có thể cài đặt từ đầu trên máy cá nhân, khởi động từng service hoặc chạy tự động bằng một lệnh duy nhất.

---

## 1. Hệ thống này làm gì và giải quyết vấn đề gì?

### Bài toán đặt ra
Trong mạng **FANET** (*Flying Ad-hoc Network*), các UAV giao tiếp với nhau và với trạm điều khiển mặt đất (**GCS/Sink**) qua kênh vô tuyến dùng chung (IEEE 802.11a, định tuyến AODV). Khi một UAV bị chiếm quyền hoặc phát động tấn công **DoS UDP Flooding** (bơm gói tin vượt quá băng thông kênh `6 Mbps`), hậu quả xảy ra dây chuyền:
- Kênh vô tuyến bị bão hòa, hàng đợi MAC bị tràn dẫn tới **rớt gói hàng loạt** (`Packet Drop`).
- Độ trễ truyền tăng vọt, các UAV vô tội xung quanh mất gói điều khiển (**C2**) dẫn đến mất liên kết (**Link Lost**).
- Các hệ thống IDS ngoại tuyến truyền thống chỉ thu toàn bộ file `.csv` / `.tr` sau khi mô phỏng kết thúc mới chạy mô hình dự đoán — **không phản ánh được khả năng cảnh báo theo thời gian thực khi mạng đang chạy**.

### Giải pháp của gói `LT_FANET_LiveSim`
1. **Kiến trúc giám sát tập trung theo cửa sổ `1 giây`:** Đúng định hướng nghiên cứu của nhóm, UAV/Sink không chạy mô hình học máy trực tiếp trên thiết bị bay; thay vào đó Sink và lớp thu thập đo đặc trưng cửa sổ `1s` gửi qua **TCP Socket (NDJSON)** về **ML Server (`ids_server.py`)** để suy luận (`~1.5–2 ms/cửa sổ`).
2. **Giảm báo động giả bằng tầng `Alert–Confirm (K=3)`:** Một cửa sổ đơn lẻ vượt ngưỡng xác suất (`p >= 0.3`) mới chỉ bị gắn nhãn **`SUSPECT` (`K=1`)**. Chỉ khi xuất hiện **3 cửa sổ liên tiếp** (`K=3`) từ cùng một UAV, hệ thống mới chốt **`CONFIRMED`**, giúp dập các báo động giả ngắn hạn khi lưu lượng hợp lệ đột tăng.
3. **Trực quan hóa đồng thời trên NetAnim (`--live-port`):** Thay vì đợi NS-3 chạy xong mới xuất file `-anim.xml` để xem lại, phiên bản NetAnim đã được vá nhận stream TCP trực tiếp từ NS-3: **ML Server**, **NetAnim GUI** và **NS-3** chạy song song ngay từ `t=0s` ở tốc độ thời gian thực `1.0x`.

### Sơ đồ kết nối giữa 3 service khi chạy Live

```text
+-------------------------------------------------------------------+
|  Windows Host (.venv Python)                                      |
|  [Service 1] ids_server.py  <-- TCP 0.0.0.0:5555 (NDJSON 1s)      |
|  - Nạp mô hình XGBoost / RF / LightGBM / PDT                      |
|  - Chấm điểm 7 đặc trưng/UAV, theo dõi Alert-Confirm (K=3)        |
|  - Trả verdict + lưu *_predictions.csv & *_summary.json           |
+-------------------------------------------------------------------+
                          ^                       |
          1s window JSON  |                       | JSON verdict
                          |                       v
+-------------------------------------------------------------------+
|  WSL2 Ubuntu (NS-3 Simulator)                                     |
|  [Service 3] LT_Normal_Live  /  LT_Attack_UDPFlood_Live           |
|  - Mô phỏng 5-20 UAV bay Gauss-Markov (IEEE 802.11a + AODV)       |
|  - Đồng bộ thời gian thực 1.0x (RealtimeSimulatorImpl)            |
+-------------------------------------------------------------------+
                          |
       0.2s live tick +   |  TCP 127.0.0.1:5655 (JSON: init/tick/node/done)
       ml verdict update  v
+-------------------------------------------------------------------+
|  WSLg Display (:0)                                                |
|  [Service 2] NetAnim --live-port 5655                             |
|  - Vẽ UAV di chuyển, tia truyền tin, vòng sóng vô tuyến           |
|  - Đổi màu tức thì: Blue / Orange / Red / Gray / Purple           |
+-------------------------------------------------------------------+
```

---

## 2. Giải thích các kịch bản mô phỏng & cơ chế hoạt động

### Môi trường mạng FANET cơ sở (`ns3/LT_LiveCommon.h`)
- **Số nút (`--nUavs`, mặc định `5`):** `UAV-0` đến `UAV-(n-2)` bay tuần tra động quanh tâm theo mô hình **Gauss-Markov 3D** (`Box [-45..45, -45..45, 27..33]`, tốc độ trung bình mặc định `5 m/s`), `UAV-(n-1)` là trạm **GCS/Sink** đặt tại trung tâm `(0, 0, 30)`.
- **Lớp vật lý & MAC:** Wi-Fi `IEEE 802.11a`, tốc độ cố định `OfdmRate6Mbps` (`ConstantRateWifiManager`), `AdhocWifiMac`, kênh truyền `YansWifiChannelHelper::Default()`.
- **Định tuyến & Năng lượng:** `AODV` bọc trong `Ipv4ListRoutingHelper` (cài static routing ưu tiên `0`, AODV ưu tiên `10` để tránh lỗi null pointer khi kịch bản kích hoạt pha tấn công giữa chừng). Pin mỗi UAV `500 J` (`11.1 V`) theo `WifiRadioEnergyModel`.

### Khung thời gian 4 pha cố định (Tổng `28s` khi Live / `40s` khi Batch)
| Pha | Khoảng thời gian | Cổng UDP | Mục đích |
| :--- | :--- | :--- | :--- |
| **1. Warm-up** | `1s -> 4s` | `9001` | Gửi gói nhỏ thăm dò để ARP và bảng định tuyến AODV hội tụ ổn định. **Loại khỏi dữ liệu ML.** |
| **2. Nền (Benign)** | `5s -> attackStart` | `9000` | Mọi UAV client gửi lưu lượng telemetry hợp lệ (`50 pps`). Bộ đếm ML được reset sạch tại `t=5.0s`. |
| **3. Sự kiện** | `attackStart -> 25s` | `9000` | Với **Normal**: tiếp tục nền. Với **DoS**: kẻ tấn công chuyển tốc độ sang `2500 pps` từ `attackStart` (mặc định `10s`). |
| **4. Thoát hàng đợi** | `25s -> simStop` | — | Ngừng phát gói để các gói đang tồn đọng thoát hết, chốt FlowMonitor CSV và XML (`simStop=28s` khi `--realtime=1`, `40s` khi batch). |

### Hai kịch bản độc lập (giữ nguyên quy tắc cách ly lớp)
1. **Kịch bản 1 — Lưu lượng bình thường (`LT_Normal_Live.cc`):**
   - Toàn bộ 4 UAV gửi gói UDP `512 B` ở tần suất `50 gói/giây` (`normalInterval=0.02s`) suốt từ `t=5s..25s`.
   - **Mục đích:** Kiểm chứng hệ thống không báo nhầm khi mạng khỏe (**False Positive** / **FAR**). Kết quả chuẩn phải đạt `fp_k3 = 0` và toàn bộ UAV trên NetAnim giữ màu xanh dương.
2. **Kịch bản 2 — Tấn công làm ngập UDP (`LT_Attack_UDPFlood_Live.cc`):**
   - Từ `5s..10s`: cả 4 UAV gửi bình thường `50 pps` (hệ thống ghi nhận nền sạch `Normal`).
   - Từ `10s..25s`: `UAV-0` (`10.1.1.1`) kích hoạt luồng Flood `2500 gói/giây` (`floodInterval=0.0004s`, ~`10.8 Mbps` IP load > `6 Mbps` 802.11a). Điều này khiến MAC queue tại `UAV-0` tràn mạnh (`mac_drops` tăng vọt) và làm nghẽn kênh vô tuyến của các UAV lân cận (`UAV-1..3`).
   - **Mục đích:** Kiểm chứng khả năng phát hiện nhanh từ `10s->11s` (`SUSPECT`), chốt cảnh báo tại `t=13s` (`CONFIRMED`, `K=3`), đồng thời quan sát được hiệu ứng phụ chân thực lên các UAV hàng xóm trên NetAnim.

### 7 đặc trưng quan sát tại Sink/Server gửi qua Socket mỗi 1 giây
| STT | Tên đặc trưng | Ý nghĩa kỹ thuật |
| :--- | :--- | :--- |
| 1 | `rx_packets` | Số gói UDP port `9000` mà Sink nhận được từ UAV đó trong cửa sổ `1s` |
| 2 | `rx_ip_bytes` | Tổng kích thước IP (bytes) nhận được trong `1s` |
| 3 | `mean_ip_packet_bytes` | Kích thước trung bình mỗi gói nhận được |
| 4 | `mean_iat_s` | Khoảng thời gian trung bình giữa 2 gói liên tiếp (*Inter-Arrival Time*, khi flood giảm mạnh xuống ~`0.001s`) |
| 5 | `std_iat_s` | Độ lệch chuẩn của IAT |
| 6 | `max_iat_s` | Khoảng cách lớn nhất giữa 2 gói trong cửa sổ `1s` |
| 7 | `iat_available` | Cờ `1` nếu có `>= 2` gói để tính IAT, `0` nếu ít hơn |

*(Ngoài 7 đặc trưng đưa vào ML, NS-3 còn gửi kèm `tx_packets`, `mac_drops`, `mean_delay_ms`, `energy_j` để log giám sát và cập nhật màu sắc/bộ đếm trực quan trên NetAnim.)*

### Bảng màu trực quan trên NetAnim Live
| Nút / Trạng thái | Màu & Kích thước | Điều kiện kích hoạt thực tế |
| :--- | :--- | :--- |
| **UAV bình thường** | Xanh dương (`size 4.0`) | Nhận đủ lưu lượng bình thường, `pred = 0`, không mất gói |
| **UAV bị nghẽn dây chuyền** | Cam (`size 5.0`) + tia vàng cam | Hàng xóm vô tội bị `mac_drops > 0`, `loss >= 10%`, `delay >= 20 ms`, hoặc tụt thông lượng |
| **UAV mất kết nối** | Xám (`size 3.5`), mất tia | Có phát gói (`tx >= 5`) nhưng Sink không nhận được gói nào (`rx = 0`) |
| **UAV nghi ngờ (K=1)** | Vàng (`size 5.0`) | `pred = 1` ở cửa sổ đơn lẻ chưa đủ `K=3` |
| **Kẻ tấn công DoS** | Đỏ (`size 7.5`) + tia đỏ đậm + vòng sóng rộng | `[DoS FLOODING]` khi mở luồng flood, chuyển `[DoS | ML CONFIRMED]` khi ML chốt `K=3` |
| **Trạm GCS/Sink** | Xanh lá $\rightarrow$ Vàng cam $\rightarrow$ **Tím (`size 6.5`)** | Tím khi nhận được xác nhận `CONFIRMED DoS` từ ML Server |

---

## 3. Cấu trúc thư mục `LT_FANET_LiveSim/`

```text
LT_FANET_LiveSim/
├── README.md                                  # Tài liệu hướng dẫn chi tiết này
├── requirements.txt                           # Danh sách phiên bản thư viện Python (khớp model joblib)
├── run_fanet_demo.py                          # Script chính điều phối tự động toàn bộ hệ thống
├── ids_server.py                              # ML TCP Server lắng nghe & phân loại cửa sổ 1s
├── models/
│   └── XGBoost__current_window_ns348.joblib   # Model XGBoost mặc định đã huấn luyện
├── data/
│   └── train.csv                              # Dữ liệu train dự phòng khi chạy --model rf|lgbm|pdt
├── ns3/
│   ├── LT_LiveCommon.h                        # Topology FANET, WindowCollector, TcpClient, AnimController
│   ├── LT_Normal_Live.cc                      # Kịch bản Normal độc lập
│   └── LT_Attack_UDPFlood_Live.cc             # Kịch bản DoS UDP Flooding độc lập
├── netanim_patch/src/
│   ├── animatormode.h                         # Khai báo live TCP receiver (--live-port) cho NetAnim
│   ├── animatormode.cpp                       # Xử lý NDJSON init/node/tick/done & vẽ beam thời gian thực
│   ├── animpropertybrowser.cpp                # Guard null pointer tránh crash khi bấm panel thuộc tính
│   ├── main.cpp                               # Nhận tham số CLI --live-port và --play
│   └── netanim.cpp                            # Ép cửa sổ NetAnim mở trên màn hình chính
└── runs/                                      # Thư mục tự sinh kết quả (CSV, XML, predictions, manifest)
```

---

## 4. Hướng dẫn cài đặt môi trường từ đầu (cho máy thành viên mới)

### Yêu cầu hệ điều hành
- **Windows 10/11 (64-bit)** có **WSL2** và **WSLg** (để hiển thị cửa sổ Linux GUI `NetAnim` trực tiếp trên Windows).

---

### Bước 1 — Cài đặt Python & `.venv` trên Windows

Mở **PowerShell** tại thư mục chứa `LT_FANET_LiveSim` (ví dụ `F:\...\repo` hoặc thư mục bạn giải nén):

```powershell
# 1. Tạo môi trường ảo Python (khuyên dùng Python 3.11–3.13)
python -m venv .venv

# 2. Kích hoạt môi trường ảo
.\.venv\Scripts\Activate.ps1

# 3. Cài đặt đúng phiên bản thư viện trong requirements.txt
pip install --upgrade pip
pip install -r LT_FANET_LiveSim\requirements.txt
```

> **Lưu ý quan trọng:** File `models/XGBoost__current_window_ns348.joblib` được đóng gói bằng `xgboost==3.4.1`, `scikit-learn==1.9.1`, `joblib==1.6.0`. Cài đúng `requirements.txt` giúp nạp model mượt mà không báo cảnh báo lệch phiên bản.

---

### Bước 2 — Cài đặt WSL2 + Ubuntu + WSLg

Mở PowerShell với quyền **Administrator** (chỉ cần làm 1 lần nếu máy chưa có WSL):

```powershell
# Cài WSL2 cùng Ubuntu 24.04
wsl --install -d Ubuntu-24.04

# Cập nhật WSL bản mới nhất để WSLg ổn định (tránh lỗi màn hình/COPY MODE trên NetAnim)
wsl --update

# Kiểm tra danh sách distro và trạng thái
wsl -l -v
```

Sau khi cài xong, mở terminal **Ubuntu** và kiểm tra biến màn hình đồ họa WSLg:

```bash
echo $DISPLAY
# Kết quả chuẩn phải là :0
```

---

### Bước 3 — Cài gói biên dịch trong Ubuntu (WSL)

Chạy trong terminal Ubuntu (WSL):

```bash
sudo apt update
sudo apt install -y \
  build-essential cmake ninja-build g++ python3 git \
  qtbase5-dev qtchooser qt5-qmake qtbase5-dev-tools libqt5widgets5 \
  iproute2
```

---

### Bước 4 — Tải & biên dịch NS-3 kèm 2 kịch bản mô phỏng

Thư mục mặc định mà script `run_fanet_demo.py` tìm kiếm trong WSL là `~/TL0810/ns-3` (nếu bạn cài ở chỗ khác, xem cách truyền `--ns3-dir` ở Mục 5).

```bash
# 1. Tạo thư mục chuẩn và clone ns-3-dev (hoặc ns-3.43+ đều tương thích)
mkdir -p ~/TL0810
cd ~/TL0810
git clone https://gitlab.com/nsnam/ns-3-dev.git ns-3

# 2. Cấu hình NS-3 (bản default tối ưu tốc độ hơn bản debug; chỉ bật các module cần thiết mặc định)
cd ~/TL0810/ns-3
./ns3 configure --build-profile=default

# 3. Copy 3 file nguồn kịch bản từ Windows vào thư mục scratch/ của NS-3
# (Sửa đường dẫn /mnt/f/... thành đúng vị trí folder LT_FANET_LiveSim trên ổ đĩa của bạn)
SRC_WIN="/mnt/f/NCKH_ICTU_2025/Using-machine-learning-to-detect-attacks-in-a-network-of-unmanned-aerial-vehicles-FANET/LT_FANET_LiveSim"
cp "$SRC_WIN/ns3/LT_LiveCommon.h" \
   "$SRC_WIN/ns3/LT_Normal_Live.cc" \
   "$SRC_WIN/ns3/LT_Attack_UDPFlood_Live.cc" \
   ~/TL0810/ns-3/scratch/

# 4. Biên dịch riêng 2 kịch bản (lần đầu build core NS-3 mất khoảng 5-15 phút tùy CPU)
./ns3 build LT_Normal_Live LT_Attack_UDPFlood_Live
```

Kiểm tra build thành công nếu thấy 2 file thực thi:
`~/TL0810/ns-3/build/scratch/ns3-dev-LT_Normal_Live-default` và `~/TL0810/ns-3/build/scratch/ns3-dev-LT_Attack_UDPFlood_Live-default`.

---

### Bước 5 — Tải, áp bản vá & biên dịch NetAnim (hỗ trợ Live Stream)

NetAnim gốc chỉ mở được file XML sau khi chạy xong. Bản vá trong `netanim_patch/src/` bổ sung `--live-port` và căn cửa sổ trên màn hình chính.

```bash
cd ~/TL0810
git clone https://gitlab.com/nsnam/netanim.git netanim

SRC_WIN="/mnt/f/NCKH_ICTU_2025/Using-machine-learning-to-detect-attacks-in-a-network-of-unmanned-aerial-vehicles-FANET/LT_FANET_LiveSim"
cp "$SRC_WIN/netanim_patch/src/"* ~/TL0810/netanim/src/

cd ~/TL0810/netanim
cmake -B build
cmake --build build -j "$(nproc)"
ln -sf ~/TL0810/netanim/build/netanim ~/TL0810/netanim/NetAnim
```

Kiểm tra nhanh NetAnim mở GUI lên được bằng lệnh:

```bash
RT="/tmp/rt-netanim"; mkdir -p "$RT" && chmod 700 "$RT"
DISPLAY=:0 QT_QPA_PLATFORM=xcb LIBGL_ALWAYS_SOFTWARE=1 XDG_RUNTIME_DIR="$RT" ~/TL0810/netanim/NetAnim --live-port 5655 &
# Thấy cửa sổ NetAnim hiện thông báo "Listening on 127.0.0.1:5655" rồi đóng cửa sổ lại
```

---

## 5. Cách khởi động hệ thống

Bạn có **2 cách chạy**: dùng **1 lệnh tự động** (nhanh, chuẩn cho demo) hoặc **tự khởi động từng service một** trên 3 terminal riêng (để hiểu rõ cơ chế và debug).

---

### Cách 1: Khởi động tự động bằng 1 lệnh (`run_fanet_demo.py`)

Từ thư mục gốc chứa `.venv` và `LT_FANET_LiveSim`, chạy trong **PowerShell**:

```powershell
# Chạy DoS Flooding live đồng thời (tự mở ML Server -> NetAnim GUI -> NS-3 1.0x realtime)
.\.venv\Scripts\python.exe LT_FANET_LiveSim\run_fanet_demo.py --scenario dos
```

*(Nếu WSL Ubuntu trên máy bạn tên là `Ubuntu` hoặc `Ubuntu-24.04` thay vì `Ubuntu-E`, hãy thêm `--distro Ubuntu-24.04`. Xem tên chính xác bằng lệnh `wsl -l -q`.)*

#### Các ví dụ lệnh hay dùng
```powershell
# 1. Chạy kịch bản Normal live (để đối chứng không báo động giả)
.\.venv\Scripts\python.exe LT_FANET_LiveSim\run_fanet_demo.py --scenario normal

# 2. Chạy cả Normal rồi đến DoS live
.\.venv\Scripts\python.exe LT_FANET_LiveSim\run_fanet_demo.py --scenario both

# 3. Chạy nhanh ở chế độ Batch rồi tự bật NetAnim phát lại file XML sau khi xong (~5-20s)
.\.venv\Scripts\python.exe LT_FANET_LiveSim\run_fanet_demo.py --scenario both --mode replay

# 4. Chạy không bật GUI và gộp chung log ML + NS-3 vào 1 cửa sổ console
.\.venv\Scripts\python.exe LT_FANET_LiveSim\run_fanet_demo.py --scenario dos --mode headless --inline

# 5. Đổi sang thuật toán học máy khác (rf | lgbm | pdt) hoặc tăng số UAV (5..20)
.\.venv\Scripts\python.exe LT_FANET_LiveSim\run_fanet_demo.py --scenario dos --model pdt --n-uavs 10
```

#### Bảng giải thích tham số của `run_fanet_demo.py`
| Tham số | Mặc định | Ý nghĩa |
| :--- | :--- | :--- |
| `--scenario` | `both` | `normal` (lưu lượng sạch), `dos` (tấn công UDP Flood), hoặc `both` (chạy lần lượt cả 2) |
| `--mode` | `live` | `live`: bật NetAnim stream + NS-3 chạy `1.0x` đồng thời; `replay`: chạy batch nhanh rồi mở XML; `headless`: chỉ chạy + lưu file, không GUI |
| `--model` | `xgboost` | Chọn bộ phân loại: `xgboost` (bundle có sẵn), hoặc `rf` / `lgbm` / `pdt` (tự fit nhanh từ `data/train.csv`) |
| `--distro` | `Ubuntu-E` | Tên WSL distro trên máy bạn (kiểm tra bằng `wsl -l -q`) |
| `--ns3-dir` | `~/TL0810/ns-3` | Thư mục NS-3 trong WSL |
| `--n-uavs` | `5` | Tổng số UAV (nút cuối cùng là GCS/Sink, hỗ trợ `5..20`) |
| `--mobility` | `gaussmarkov` | `gaussmarkov` (bay ngẫu nhiên mượt 3D) hoặc `const` (vận tốc đều) |
| `--normal-interval` | `0.02` | Chu kỳ gửi gói bình thường (`0.02s` = `50 gói/s`) |
| `--flood-interval` | `0.0004` | Chu kỳ gửi gói tấn công DoS (`0.0004s` = `2500 gói/s`) |
| `--seed`, `--run` | `42`, `1` | Cặp hạt giống ngẫu nhiên đảm bảo tái lập kết quả |
| `--port`, `--anim-port` | `5555`, `5655` | Cổng TCP ML Server (Windows) và NetAnim stream (WSL) |
| `--trace` | *(tắt)* | Bật ghi file ASCII trace `*-ipv4.tr` (file nặng, chỉ bật khi cần soi từng gói) |
| `--inline` | *(tắt)* | Gộp output của ML Server chung console hiện tại thay vì mở cửa sổ riêng |
| `--out-dir` | `LT_FANET_LiveSim/runs` | Thư mục lưu đầu ra |

---

### Cách 2: Khởi động thủ công từng service một (3 Terminal riêng)

Cách này giúp từng thành viên nhìn rõ giao tiếp mạng thật giữa **ML Server (Windows)** $\leftrightarrow$ **NS-3 (WSL)** $\rightarrow$ **NetAnim (WSLg)**:

#### Terminal 1 (PowerShell Windows) — Khởi động Service 1: `ids_server.py`
Mở PowerShell tại thư mục gốc chứa `.venv`:

```powershell
.\.venv\Scripts\python.exe LT_FANET_LiveSim\ids_server.py --host 0.0.0.0 --port 5555 --model xgboost --confirm-k 3 --max-sessions 0
```
- **Nhiệm vụ:** Nạp model `XGBoost`, mở TCP `0.0.0.0:5555` và giữ chờ vô hạn (`--max-sessions 0`) để có thể chạy nhiều lượt NS-3 liên tiếp mà không cần khởi động lại server.
- **Dấu hiệu sẵn sàng:**
  `[ids] listening=0.0.0.0:5555 model=XGBoost__current_window_ns348.joblib k=3`

#### Terminal 2 (WSL Ubuntu) — Khởi động Service 2: `NetAnim` chế độ Live
Mở terminal WSL Ubuntu:

```bash
RT="/tmp/rt-netanim"
mkdir -p "$RT" && chmod 700 "$RT"
DISPLAY=:0 QT_QPA_PLATFORM=xcb LIBGL_ALWAYS_SOFTWARE=1 XDG_RUNTIME_DIR="$RT" \
  ~/TL0810/netanim/NetAnim --live-port 5655
```
- **Nhiệm vụ:** Mở giao diện đồ họa NetAnim lắng nghe stream JSON tại `127.0.0.1:5655`.
- **Dấu hiệu sẵn sàng:** Cửa sổ NetAnim hiện lên ở màn hình chính với dòng `"Listening on 127.0.0.1:5655 (waiting for simulation...)"`.

#### Terminal 3 (WSL Ubuntu) — Khởi động Service 3: Kịch bản mô phỏng `NS-3`
Mở thêm một terminal WSL Ubuntu khác để chạy NS-3 kết nối tới cả Service 1 (`$GW_IP:5555`) lẫn Service 2 (`127.0.0.1:5655`):

```bash
# 1. Lấy IP gateway của Windows từ phía WSL (ML Server đang lắng nghe tại đây)
GW_IP=$(ip -4 route show default | awk '{print $3}')
echo "Windows Host IP = $GW_IP"

# 2. Tạo thư mục output và chạy kịch bản DoS Live đồng bộ thời gian thực 1.0x
mkdir -p /tmp/fanet_out
cd ~/TL0810/ns-3
./ns3 run --no-build "LT_Attack_UDPFlood_Live --seed=42 --run=1 --nUavs=5 --attackerId=0 --attackStart=10 --mobility=gaussmarkov --realtime=1 --server=${GW_IP}:5555 --animPort=5655 --outputPrefix=/tmp/fanet_out/dos_demo"
```

> **Chạy biến thể độc lập trên Terminal 3:**
> - **Đổi sang kịch bản Normal:** thay `LT_Attack_UDPFlood_Live ...` bằng `LT_Normal_Live --seed=42 --run=1 --nUavs=5 --mobility=gaussmarkov --realtime=1 --server=${GW_IP}:5555 --animPort=5655 --outputPrefix=/tmp/fanet_out/normal_demo`
> - **Chạy NS-3 độc lập (tắt ML Server):** đặt `--server=` (giá trị rỗng sau dấu `=`)
> - **Chạy nhanh không live GUI rồi mở xem lại XML:** đặt `--realtime=0 --animPort=0`, sau khi chạy xong dùng:
>   `DISPLAY=:0 QT_QPA_PLATFORM=xcb LIBGL_ALWAYS_SOFTWARE=1 XDG_RUNTIME_DIR=/tmp/rt-netanim ~/TL0810/netanim/NetAnim /tmp/fanet_out/dos_demo-anim.xml --play`

---

## 6. Đầu ra sau mỗi lần chạy (`runs/run_<YYYYMMDD_HHMMSS>/<normal|dos>/`)

| File | Nội dung |
| :--- | :--- |
| `*_s42_r1.csv` | Dữ liệu **FlowMonitor** 23 cột tương thích schema UAVIDS-2025 (lưu lượng từng flow, drop rate, delay, jitter, nhãn ground-truth theo nguồn) |
| `*_s42_r1-anim.xml` | File trace **NetAnim** để mở lại bất kỳ lúc nào không cần chạy lại NS-3 |
| `*_predictions.csv` | Nhật ký suy đoán từng giây `t=6..25s` cho từng UAV (`p_attack`, `pred`, `streak`, `confirmed`, `actual`, `inference_ms`) |
| `*_summary.json` | Chỉ số tổng hợp của phiên (`tp_k1`, `fp_k1`, `fp_k3`, `first_k1_alarm_s`, `first_k3_alarm_s`, `median_inference_ms`, SHA-256) |
| `*_manifest.json` | Hồ sơ đối soát thí nghiệm đầy đủ (tham số đầu vào, metric mạng, hash SHA-256 của toàn bộ tệp xuất) |

---

## 7. Xử lý các lỗi thường gặp (Troubleshooting)

1. **`Failed to connect to ML server at 172.x.x.1:5555` (từ WSL gọi sang Windows):**
   - Nguyên nhân phổ biến nhất là **Windows Defender Firewall** chặn kết nối inbound từ card mạng ảo WSL (`vEthernet (WSL)`).
   - Khắc phục: khi chạy lần đầu, bấm **Allow access** trên pop-up Windows Firewall, hoặc mở PowerShell Admin chạy:
     ```powershell
     New-NetFirewallRule -DisplayName "Allow WSL to FANET IDS Port 5555" -Direction Inbound -LocalPort 5555 -Protocol TCP -Action Allow
     ```
2. **Lỗi `wsl -d Ubuntu-E ... There is no distribution with the supplied name`:**
   - Tên WSL trên máy bạn khác `Ubuntu-E`. Chạy `wsl -l -q` để xem tên đúng (thường là `Ubuntu` hoặc `Ubuntu-24.04`) rồi truyền thêm `--distro <tên_đúng>`.
3. **Lỗi NetAnim bị khung đen / `[WARN:COPY MODE]` / không mở được GUI:**
   - Chạy `wsl --update` trong PowerShell để nâng WSLg lên bản mới (đã kiểm chứng ổn định trên `WSL 3.0.5.0`), và đảm bảo chạy kèm đúng biến môi trường `QT_QPA_PLATFORM=xcb LIBGL_ALWAYS_SOFTWARE=1`.
4. **Cảnh báo `scikit-learn` / `xgboost` khi nạp file `.joblib`:**
   - Bạn đang dùng Python hệ thống thay vì `.venv`, hoặc chưa chạy `pip install -r LT_FANET_LiveSim\requirements.txt`.
5. **Chạy chế độ `--mode live` bị chậm hơn thời gian thực 1.0x khi mở `--trace`:**
   - Khi chạy trực tiếp ở `1.0x`, giữ mặc định không bật `--trace` (đã tối ưu ghi XML gọn `EnablePacketMetadata(false)` nên 28 giây mô phỏng chạy khớp ~28 giây thực).
