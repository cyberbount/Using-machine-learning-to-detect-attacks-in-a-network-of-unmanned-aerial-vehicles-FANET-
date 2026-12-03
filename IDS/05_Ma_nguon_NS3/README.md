# ns3_scenarios — Cấu trúc thư mục

## `LT_kich_ban/` — Bộ kịch bản chính thức của đề tài (quy ước đặt tên LT_<Nhóm>_<Tên>)

Toàn bộ kịch bản bắt đầu bằng tiền tố `LT_` kèm tên kịch bản nằm trong folder riêng này:

- Nhóm N (nền): `LT_Normal_Baseline.cc`, `LT_Normal_VideoStream.cc`, `LT_Normal_BenignBurst.cc`
- Nhóm F (flooding): `LT_Attack_UDPFlood_Single.cc`, `LT_Attack_UDPFlood_DDoS.cc`, `LT_Attack_UDPFlood_Pulsing.cc`
- Nhóm T (TCP SYN, 4 hướng cài đặt, mỗi hướng 1 folder): `LT_Attack_TCPSYN_{HalfOpen,SpoofIP,RawRST,BlockInbound}/`
- Nhóm B/W/S (định tuyến): `LT_Attack_Blackhole_Full.cc`, `LT_Attack_Grayhole_Selective.cc`, `LT_Attack_Wormhole_Tunnel.cc`, `LT_Attack_Sybil_SpoofIP.cc`

Mô tả chi tiết kịch bản, tham số, quy ước nhãn: xem `LT_kich_ban/README_LT_kich_ban.md`.

**Quy ước khi bổ sung kịch bản mới**: tên file bắt đầu `LT_<Nhóm>_<Tên>.cc`, đặt ngay trong `LT_kich_ban/` (kịch bản có nhiều hướng cài đặt → 1 folder con `LT_<Nhóm>_<Tên>/`).

## File ngoài `LT_kich_ban/`

- `fanet-uavids-blackhole.cc`, `fanet-uavids-multiscenario.cc` — tệp legacy giai đoạn đầu (không thuộc bộ LT_ chính thức, giữ để truy vết).
- `drive-download-20261031T063554Z-1-001/` — CSV luồng thu thập từ môi trường phát triển (ns-3.43), dữ liệu nguồn cho kiểm định (LT_Attack_UDPFlood_Pulsing s42_r1 v.v.).

## Quy ước bất di bất dịch (nguyên tắc PROJECT_BIBLE)

Mỗi lớp lưu lượng có mã kịch bản, seed/run, file kết quả và manifest riêng; tuyệt đối không gộp Normal/UDP-flood/TCP-SYN trong một executable — chỉ gộp ở hậu xử lý sau kiểm định.
