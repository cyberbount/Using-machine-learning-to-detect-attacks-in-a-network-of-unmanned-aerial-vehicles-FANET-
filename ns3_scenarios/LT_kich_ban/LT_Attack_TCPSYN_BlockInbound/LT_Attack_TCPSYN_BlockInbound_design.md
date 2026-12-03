# LT_Attack_TCPSYN_BlockInbound — thiết kế (Phương án B — khuyên dùng)

**Cơ chế:** raw SYN IP thật + **`RateErrorModel` rate=1.0 trên device của attacker, bật từ
attackStart** → toàn bộ gói đến attacker (SYN|ACK) bị rơi → attacker TCP không bao giờ thấy
SYN-ACK → **không RST** → socket SYN_RCVD tích lũy tại sink, sink retransmit SYN-ACK tới giới
hạn → **mục tiêu DoS trạng thái đạt được**, giữ IP thật (nhãn sạch).

Kỹ thuật trùng với `LT_Attack_Grayhole_Selective` (attach ReceiveErrorModel + bật bằng
Schedule) — đã kiểm chứng mẫu code đó tồn tại; khác biệt: ErrorRate=1.0 và block ở phía attacker.

**Hạn chế đã ghi trong header code:** chặn inbound cũng chặn AODV HELLO đến attacker → route
các nút khác tới attacker có thể hết hạn trong pha tấn công (SYN đi ra không ảnh hưởng vì
dst=sink đã có route). Phân tích khi chạy thật.

**Trạng thái kiểm chứng:** compile PASS (ns-3-dev, 2026-11-07, sau khi vá lỗi compile thật:
bỏ dòng `RanVar` thừa — `RandomVariableValue` không có trong scope; default của RateErrorModel
đã là Uniform(0,1)). **Runtime CHƯA chạy.** Còn thiếu: smoke runtime + run NS-3.43.
