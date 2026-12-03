# LT_ — Bộ kịch bản NS-3 sinh dữ liệu huấn luyện IDS cho FANET

10 file kịch bản tự chứa, xuất CSV **khớp từng ký tự 23 cột schema UAVIDS-2025**
(đã đối chiếu với `data/UAVIDS-2025.csv`). Tiến trình 4 pha: warm-up cổng 9001
(1–4s, bị loại khỏi CSV) → bình thường cổng 9000 (5→attackStart) → sự kiện
(attackStart→25s) → dừng 40s + `CheckForLostPackets()`.

## Danh mục kịch bản

| File | ID | Nhãn tấn công | Cơ chế |
|---|---|---|---|
| `LT_Normal_Baseline.cc` | N-01 | Normal Traffic | Telemetry 192B @ 0.2s từ mọi UAV |
| `LT_Normal_VideoStream.cc` | N-02 | Normal Traffic | 1 UAV truyền 1470B @ 0.01s (tải cao hợp lệ) |
| `LT_Normal_BenignBurst.cc` | N-03 | Normal Traffic | Burst 200B @ 0.005s trong 3s rồi về bình thường |
| `LT_Attack_UDPFlood_Single.cc` | F-01 | Flooding Attack | 1 nguồn xả 512B @ 0.0005s (2000 gói/s) |
| `LT_Attack_UDPFlood_DDoS.cc` | F-02 | Flooding Attack | Nhiều nguồn (--attackerIds "1,3,5"), lệch --stagger |
| `LT_Attack_UDPFlood_Pulsing.cc` | F-03 | Flooding Attack | Xung 0.5s bật / 2.0s tắt lặp lại |
| `LT_Attack_Blackhole_Full.cc` | B-01 | Blackhole Attack | Route-poisoning, drop 100% |
| `LT_Attack_Grayhole_Selective.cc` | B-02 | Blackhole Attack | Route-poisoning + ErrorModel drop 50% hoặc theo kích thước |
| `LT_Attack_Wormhole_Tunnel.cc` | W-01 | Wormhole Attack | Tunnel out-of-band: kênh Yans riêng 54 Mbps, 10.2.2.0/24 |
| `LT_Attack_Sybil_SpoofIP.cc` | S-01 | Sybil Attack | IP aliases 10.1.1.200+ qua lớp `SybilClient` tự viết |

## Biên dịch

```bash
cp LT_*.cc <thu-muc-ns3>/scratch/
cd <thu-muc-ns3>
./ns3 build
```

## Thực thi

```bash
# Nhóm Normal
./ns3 run "LT_Normal_Baseline --seed=42 --run=1 --nUavs=7 --mobility=const"
./ns3 run "LT_Normal_VideoStream --seed=42 --run=1 --videoUav=0"
./ns3 run "LT_Normal_BenignBurst --seed=42 --run=1 --attackStart=10 --burstUav=0"

# Nhóm Flooding
./ns3 run "LT_Attack_UDPFlood_Single --seed=42 --run=1 --attackerId=0 --floodInterval=0.0005"
./ns3 run "LT_Attack_UDPFlood_DDoS --seed=42 --run=1 --attackerIds=1,3 --stagger=0.5"
./ns3 run "LT_Attack_UDPFlood_Pulsing --seed=42 --run=1 --burstLen=0.5 --burstGap=2.0"

# Nhóm Blackhole/Grayhole
./ns3 run "LT_Attack_Blackhole_Full --seed=42 --run=1 --attackerId=0"
./ns3 run "LT_Attack_Grayhole_Selective --seed=42 --run=1 --dropMode=random --dropRate=0.5"
./ns3 run "LT_Attack_Grayhole_Selective --seed=42 --run=2 --dropMode=size --sizeThreshold=400"

# Wormhole và Sybil
./ns3 run "LT_Attack_Wormhole_Tunnel --seed=42 --run=1 --w1Id=0 --w2Id=2"
./ns3 run "LT_Attack_Sybil_SpoofIP --seed=42 --run=1 --sybilCount=4"

# Bắt gói Wireshark / tắt trace nặng cho chạy hàng loạt:
./ns3 run "LT_Attack_UDPFlood_Single --pcap=1 --trace=0 --anim=0"
```

## Tham số chung mọi file

`--seed`, `--run`, `--nUavs` (5..20), `--attackStart` (7..20), `--mobility
const|gaussmarkov`, `--gmSpeed`, `--outputPrefix` (bỏ trống → tự ghép
`LT_<Kịch_bản>_s<seed>_r<run>`), `--pcap`, `--anim`, `--trace`, `--labelAll`.

## Quy ước nhãn (phải ghi rõ khi công bố dữ liệu)

- **Mặc định theo pha (UAVIDS-style):** mọi flow khởi động từ `attackStart`
  trở đi mang nhãn kịch bản; trước đó là `Normal Traffic`.
- `--labelAll=1`: toàn bộ CSV mang nhãn kịch bản (mỗi file = một phiên thu).
- Sybil hỗ trợ thêm `--labelMode=source`: chỉ flow của IP thật + IP giả của
  attacker mới mang nhãn Sybil.

## Lưu ý trung thực

1. Dữ liệu sinh ra là **dữ liệu của nhóm có schema tương thích UAVIDS-2025**,
   không phải benchmark gốc (NS-3.45/802.11a ≠ NS-3.24/802.11ac của benchmark) —
   phải ghi rõ nguồn khi đưa vào huấn luyện.
2. Bộ file này **chưa biên dịch thử tại đây**: chạy `./ns3 build` trước; gửi
   output lỗi compile để sửa. Đặc biệt kiểm tra B-02 (`SizeErrorModel` — tên
   thuộc tính `MinSize`/`MaxSize` cần xác minh trên bản ns-3 đang dùng) và
   W-01 (routing hai kênh).
3. **Đã sửa lỗi crash "dereference zero pointer" tại attackStart (tìm thấy khi
   chạy trên ns-3.43):** 4 file dùng static route (B-01, B-02, W-01, bản
   `fanet-uavids-blackhole` cũ) giờ cài AODV qua `Ipv4ListRoutingHelper`
   (static ưu tiên 0 < AODV ưu tiên 10) thay vì `SetRoutingHelper(aodv)` trực
   tiếp — trước đó node không có `Ipv4StaticRouting` nên `GetStaticRouting()`
   trả null. Các file Normal/Flooding/Sybil không dùng static route nên không
   ảnh hưởng.
3. Blackhole/Grayhole hoạt động tốt nhất khi attacker cách victim ≤ 1–2 hop
   (vòng ring 40m + 802.11a 6Mbps đạt điều này với nUavs ≤ 20).
4. `--pcap=1` với F-01/F-02 tạo file PCAP rất lớn; dùng `--trace=0 --anim=0`
   khi chạy hàng loạt 200 lượt.
