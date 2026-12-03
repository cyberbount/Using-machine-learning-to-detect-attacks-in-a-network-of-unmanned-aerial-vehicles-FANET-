# LT_Attack_TCPSYN_HalfOpen — thiết kế (Phương án D — ĐÃ CỨU, khuyến nghị làm lớp chính)

**Cơ chế:** raw SYN IP thật (như C) + **stack internet của attacker KHÔNG có TcpL4Protocol**
(tự tổng hợp theo đúng thứ tự `InternetStackHelper::Install` — internet-stack-helper.cc dòng
319–375 — nhưng bỏ TCP; IPv4/ARP/ICMP/UDP/TrafficControl/PacketSocket đủ).

**Vì sao hoạt động (kiểm chứng từ source ns-3, ipv4-l3-protocol.cc dòng 1100–1107):**
`Ipv4L3Protocol::Receive` giao bản sao cho raw socket TRƯỚC, rồi `GetProtocol(6)` — với node
không có TCP trả về null → **SYN-ACK bị bỏ qua trong lặng: không RST, không ICMP, không crash**.
Tương đương attacker thật dùng `iptables -p tcp --sport 9000 -j DROP`.

**Bằng chứng smoke (ns-3-dev 2026-11-07, synRate 200, background 0):**

| Chỉ số | Giá trị đo |
|---|---|
| Flow TCP trong CSV | 2.999, `TxPackets=1` (SYN thuần — không RST gộp), MPS=40, nhãn Flooding Attack |
| RST | **0** |
| SYN\|ACK từ sink | ~8.000+ gói: 200/s ban đầu + **các đợt retransmit backoff 1/3/7/15/31 s** (m_synRetries=6), kéo dài đến hết 40 s |
| Socket nửa-mở | ~3.000 tồn tại đến hết sim — RSS **93,6 MB vs 64 MB (RawRST)** = +46% tích lũy |
| Wall time | 8,95 s |

**Khác biệt so với C (RawRST):** C là vòng SYN/SA/RST (socket bị phá ngay); D là half-open
accumulation **thật** — mục tiêu DoS đạt được, kèm tải ngược SYN-ACK retransmit có thể đo.

**Hạn chế:** attacker không có TCP = mô hình "firewall lọc toàn bộ TCP inbound" (một dạng
attacker thực tế); IPv6 không cài trên attacker (các nút khác có — dị biệt đã ghi); pre-smoke
trên ns-3-dev, cần 1 run xác nhận ns-3.43 trước khi fill manifest chính thức.
