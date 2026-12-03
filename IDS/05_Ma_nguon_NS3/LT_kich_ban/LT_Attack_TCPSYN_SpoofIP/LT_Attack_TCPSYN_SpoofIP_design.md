# LT_Attack_TCPSYN_SpoofIP — thiết kế (Phương án A)

**Cơ chế:** raw socket với **`IpHeaderInclude = true`** → `SynFloodSender` tự build
`Ipv4Header` (nguồn **giả**: xoay vòng `10.1.1.<200 + i%55>`) + `TcpHeader` SYN. SYN-ACK của
sink tìm về IP giả → ARP không bao giờ giải được → SYN-ACK rơi tại sink → **không RST** →
socket SYN_RCVD tích lũy. Đây là cơ chế SYN flood **chuẩn giáo trình**.

**Phân biệt với Sybil (quan trọng, đã ghi trong code):** giả IP ở đây là cơ chế làm SYN-ACK
mất đường về (không có ai nhận), KHÔNG phải tràn lan danh tính để đánh lừa số lượng nút;
nhãn vẫn là "Flooding Attack".

**Lưu ý dataset:** `SrcAddr` trong CSV là **các IP giả** — khi gop với dataset khác phải ghi
rõ trong manifest; `labelMode=source` ở biến thể này nhận theo **protocol==6** (chỉ attacker
gửi TCP), không theo địa chỉ.

**Trạng thái kiểm chứng:** compile PASS (ns-3-dev, 2026-11-07). **Runtime CHƯA chạy.**
Còn thiếu: smoke runtime (kiểm tra FlowMonitor phân loại được flow từ IP giả + ARP-drop
SYN-ACK tại sink) + run NS-3.43.
