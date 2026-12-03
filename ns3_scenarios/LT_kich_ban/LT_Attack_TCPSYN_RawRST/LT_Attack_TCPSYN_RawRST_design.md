# LT_Attack_TCPSYN_RawRST — thiết kế (Phương án C)

**Cơ chế:** raw SYN với IP thật (đúng bản đã SMOKE trên ns-3-dev 2026-11-07 — CSV `146e40fb…`,
trace `a3df7aac…`, 2.999 flow TCP, MeanPacketSize 40, 200 SYN/s tổng). Hành vi đã đo: mỗi kết
nối = SYN → SYN|ACK (+1 retransmit) → **RST từ attacker** → socket nửa-mở tại sink bị phá ngay
→ **không tích lũy trạng thái**. Signature = vòng SYN/SA/RST (khác UDP flood, học được), không
phải half-open accumulation chuẩn.

**Khi nào dùng:** giữ đúng hiện trạng đã đo / làm mốc đối chứng với BlockInbound (B) và
SpoofIP (A). Tham số đầy đủ: `--synRate --synSize --maxConnections --attackStart --background
--labelMode` + bộ LT_ chung (`--seed --run --nUavs --mobility --outputPrefix --pcap --anim --trace`).

**Trạng thái kiểm chứng:** compile PASS (ns-3-dev 2026-11-07) + runtime PASS (smoke 5,52 s,
64 MB). **Còn thiếu:** 1 run xác nhận trên NS-3.43 (LAPTOP-UPPFL624) trước khi fill manifest.

Checklist chạy: dùng quy trình `EXP-006_smoke_laptop.sh`
(RESEARCH_MEMORY/experiments/EXP-006_tcpsyn/) — đổi tên binary/output theo RawRST.
