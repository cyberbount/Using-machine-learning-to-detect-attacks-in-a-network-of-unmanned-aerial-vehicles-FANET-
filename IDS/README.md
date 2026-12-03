# IDS/ — Gói Minh Chứng Tổng Hợp Cho Hội Đồng

**Đề tài:** Sử dụng phương pháp học máy để phát hiện tấn công trong mạng các thiết bị bay không người lái (FANET)
**Mã số:** S2026-07-50 · **Chủ nhiệm:** Lê Thị Minh Huệ · **GVHD:** ThS. Đỗ Đình Lực · **ICTU, 11/2026**

Thư mục này gom **toàn bộ artifact liên quan** để hội đồng mở 1 chỗ là thấy đủ: báo cáo, dữ liệu, notebook, mô hình, kết quả, mã nguồn NS-3. Mọi file đều là **bản COPY byte-for-byte** — file gốc trong repo giữ nguyên vị trí (không có gì bị di chuyển/xóa). Mỗi file có SHA-256 ghi trong `SHA256SUMS.txt`.

---

## 1. Đọc gì trước? (thứ tự đề xuất)

| Thứ tự | File / thư mục | Mục đích |
|--------|----------------|---------|
| 1 | `00_Bao_cao/Bao_cao_Cuoi.docx` | **Báo cáo tổng kết** (71 trang, 24 bảng, 491 đoạn) — nội dung chính của đề tài |
| 2 | `README.md` (file này) | Bản đồ nhanh: báo cáo ↔ artifact |
| 3 | `02_Notebook/FANET_IDS_Notebook.ipynb` | Notebook chính — toàn bộ pipeline, 47→54 cells, chạy được trong PyCharm/Jupyter |
| 4 | `04_Ket_qua/` | Kết quả số (CSV/JSON) để đối chiếu từng bảng trong báo cáo |

---

## 2. Ánh xạ Báo cáo → Artifact

| Bảng trong báo cáo | Artifact tương ứng |
|----|----|
| **Bảng 14** (benchmark 7 model) | `04_Ket_qua/EXP-008_benchmark_seed42.csv` — LightGBM 96.4477/96.6629/0.3247/99.8333 khớp từng chữ số |
| **Bảng 15** (PDT 455 nút, 1.16 MB) | `04_Ket_qua/EXP-007_pdt_results.json` + `03_Minh_chung/` |
| **Bảng 16** (trục B: luật + ML) | `03_Minh_chung/04_Du_lieu_va_cau_hinh/selected-configurations.json` |
| **Bảng 20** (holdout runs 11–20, K=1/2/3) | `04_Ket_qua/EXP-005_holdout_alert_confirm_final.csv` — 174/90/6 FP, 77/77 events |
| **Bảng 22** (TCP SYN probe, K=1/2/3) | `04_Ket_qua/EXP-006_tcpsyn_alert_confirm_final.csv` — 0/0/0 FP, 40/40 events |
| **Bảng 23** (RF sweep bão hòa) | `04_Ket_qua/EXP-003_rf_saturation.md` + `EXP-003_results.csv` |
| **Bảng 17** (Alert–Confirm K) | `04_Ket_qua/EXP-004_alert_confirm_K1K2K3.csv` |
| **Mục 4.10** (hạn chế) | Thống nhất với `04_Ket_qua/LT_Tong_quan_repro.json` + challenge findings §9.5 trong notebook |

---

## 3. Notebook chính — `02_Notebook/FANET_IDS_Notebook.ipynb`

54 cells, **Run All 0 error** (đã verify trên kernel `fanet_venv`: Python 3.13.11, sklearn 1.9.0, xgboost 3.4.1, lightgbm 4.7.0).

Các mục:

| Mục | Nội dung |
|-----|---------|
| 1–8 | Benchmark đa lớp trên UAVIDS-2025 (tiền xử lý, 7 model, confusion matrix, FAR/DR, bảng chốt 8.3) |
| 9 | **Adversarial challenge evaluation** — zero-shot trên `UAVIDS-2025_challenge_v1.csv`: PDR là tín hiệu **duy nhất** của Blackhole (recall 87→2% khi PDR suppressed), FAR=100% khi benign traffic tốc độ cao, Wormhole detection không dùng delay/jitter |
| 10 | **Nạp dữ liệu mới** — chuẩn hóa schema + gate kiểm tra + chạy thực tế (dùng cho demo hội đồng: đổi `DATA_PATH` ở cell 10.1 rồi chạy lại Section 10) |

**Input mặc định của Section 10** = `data/UAVIDS-2025_challenge_v1.csv` (đường dẫn tương đối từ thư mục gốc repo). Khi mở notebook trong `IDS/`, sửa thành `../01_Du_lieu/UAVIDS-2025_challenge_v1.csv`. Để chạy: đổi `DATA_PATH` → Run All Section 10 → verdict tự động.

> **Lưu ý:** notebook đọc dữ liệu bằng đường dẫn tương đối từ thư mục gốc repo (`data/...`, `RESEARCH_MEMORY/...`). Khi mở trong `IDS/`, cần trỏ `DATA_PATH` sang `../01_Du_lieu/` hoặc chạy trong repo gốc.

---

## 4. Dữ liệu — `01_Du_lieu/`

| File | Mô tả | SHA-256 (đầu) |
|------|-------|---------------|
| `UAVIDS-2025.csv` | Benchmark gốc, 122.171 flows, 23 cột, 5 lớp, NS-3.24/802.11ac (Zeng et al., IEEE CNS 2025, DOI:10.21227/j5p4-zt27) | d50d339f… |
| `UAVIDS-2025_challenge_v1.csv` | **Adversarial stress-test** — cùng schema/FlowID/label, 4 scenario warp 1 tín hiệu đặc trưng mỗi lớp (S1 slow-flood, S2 partial-blackhole, S3 bulk-benign, S4 wormhole-lowlat) | a5615c8e… |
| `UAVIDS-2025_challenge_v1_scenarios.csv` | Sidecar map FlowID → scenario_id (chỉ tra cứu, không chứa đặc trưng) | 486c4e74… |
| `UAVIDS-2025_challenge_v1_manifest.json` | Manifest: seed 2026, transformations, invariants đã kiểm | 34b6104a… |

---

## 5. Kết quả — `04_Ket_qua/`

| File | Nội dung |
|------|---------|
| `EXP-008_benchmark_seed42.csv` | Benchmark **đã tái lập** (pinned env): 8 model × Acc/mF1/FAR/DR — khớp tuyệt đối với báo cáo (Bảng 14) |
| `EXP-008_latency_single_sample.csv` | Độ trễ suy luận đơn mẫu: mean/p50/p95/p99 |
| `EXP-008_coldstart_by_srcaddr.csv` | Cold-start split theo SrcAddr 80/20 (kháng overfitting theo IP) |
| `EXP-008_confirmation_seed2026.csv` | Confirmation split seed 2026 — split chưa từng quan sát |
| `EXP-008_results.json` | Toàn bộ EXP-008 (3 phase + meta + C\* SVM grid) |
| `LT_Tong_quan_results.csv` | Bảng tổng hợp LT tổng quan (9 model + Dummy, Phase 8.3) |
| `LT_Tong_quan_perclass.csv` | Recall + Wilson 95% CI per class × model |
| `LT_Tong_quan_mcnemar.csv` | McNemar pairwise giữa top-4 (XGB≈LGBM p=0.9487, không khác biệt) |
| `LT_Tong_quan_bootstrap_ci.csv` | Bootstrap 1000 CI cho Macro-F1 |
| `LT_Tong_quan_latency.csv` | Latency µs (PDT 152µs nhanh nhất trong model thực) |
| `LT_Tong_quan_repro.json` | Reproducibility: git commit, input SHA-256, versions, seed |
| `master_summary.csv` | **Bảng chốt** (Section 8.3 thống nhất) — mọi chỉ số 1 bảng |
| `EXP-003_rf_saturation.md`+`exp003_results.csv` | RQ3 — bão hòa số cây RF (n25 d10 l5 = mF1 0.9568, 1.16 MB, −98% nút) |
| `EXP-004_alert_confirm_K1K2K3.csv` | Alert–Confirm K=1/2/3 trên test set minh chứng |
| `EXP-005_holdout_alert_confirm_final.csv` | Hold-out runs 11–20: DR 100% (1.165/1.165), FAR 1.1922%/0.6166%/0.0411%, 77/77 sự kiện |
| `EXP-006_tcpsyn_alert_confirm_final.csv` | Domain-shift probe TCP SYN: FAR 0%, 40/40 sự kiện (UDP-trained model) |

---

## 6. Minh chứng gốc — `03_Minh_chung/`

Gói đóng độc lập ngày **2026-10-30** (45 files, có `SHA256SUMS.txt` riêng). Cấu trúc:
- `01_Ma_nguon_NS3/` — `fanet-udp-live.cc` (bản live: stdout + ACK barrier `@WINDOW_END`), `fanet-udp-varied.cc`, `source-dataset-snapshot.cc`
- `02_Script_Python/` — `demo_ns3_live.py`, `demo_ns3_live_batchable.py`, `demo_trace_replay.py` (replay offline có regex cửa sổ + XGBoost predict_proba ngưỡng 0.3)
- `03_Mo_hinh/` — `XGBoost__current_window.joblib` (bundle retrain xgboost 3.4.1, SHA256 f624a680…) + `selected-configurations.json` (8 phương pháp)
- `04_Du_lieu_va_cau_hinh/` — `input-manifest.json` (200 lượt seeds 42, runs 1–20), `split-plan.json`, `feature-groups.json`, `evaluation-protocol.json`
- `05_Ket_qua_ngoai_tuyen/` — `test-predictions.csv` (16.000 rows, 20 cols), `test-summary.csv`, `validation-predictions.csv`
- `06_Ket_qua_tich_hop/` — `live-test-predictions.csv` (3.200 rows) + `live-processing-times.csv` + `live-barrier-times.csv` (feature≈1–2 ms, inference 1.5–2.6 ms, barrier≈4.5 ms, p99<10 ms) + `completed-scenarios.csv` (40/40)
- `07_Moi_truong/` — manifest môi trường triển khai trên máy phát triển (WSL Ubuntu, NS-3.45)

> Cảnh báo trung thực: `README.md` trong `03_Minh_chung/` ghi rõ: đây là dữ liệu của **nhóm có schema tương thích UAVIDS-2025**, không phải benchmark gốc — NS-3.45/802.11a ≠ NS-3.24/802.11ac. PHẢI ghi rõ nguồn khi công bố học thuật.

---

## 7. Mã nguồn NS-3 — `05_Ma_nguon_NS3/LT_kich_ban/`

14 kịch bản `.cc` (chuẩn NS-3.43/3.48) sinh dữ liệu huấn luyện:
- 3 kịch bản normal (baseline / video / burst hợp lệ)
- 3 kịch bản Flooding (single / DDoS / pulsing)
- 2 Blackhole/Grayhole (route-poisoning, ErrorModel drop)
- 1 Wormhole (tunnel out-of-band Yans riêng), 1 Sybil (IP aliases)
- 4 folder TCP SYN (HalfOpen) + `fanet-udp-live.cc` bản live

Chi tiết biên dịch + thực thi: `ns3_scenarios/LT_kich_ban/README.md` (bản gốc trong repo) hoặc đọc trực tiếp các file `.cc`.

---

## 8. SHA256SUMS — `SHA256SUMS.txt`

Mọi file trong `IDS/` có SHA-256 ghi lại đây. Để verify:

```bash
cd IDS/
sha256sum -c SHA256SUMS.txt
```

Mục tiêu: hội đồng tự kiểm tra gói chưa bị sửa đổi kể từ lúc đóng gói.

---

## 9. Giới hạn đã biết (phải nói khi demo)

1. **Dữ liệu mô phỏng** (cả trục A và B) — chưa kiểm thử trên UAV vật lý; kết quả là proof-of-concept.
2. **Flow-level split** trục A — flow cùng phiên có thể nằm cả train và test (rò rỉ mức phiên; FlowID benchmark chỉ là số thứ tự).
3. **Chưa biết clean hay không cho dữ liệu hội đồng đưa vào** — tool `FANET_IDS_Notebook.ipynb` Section 10 gate kiểm tra schema/missing/dup/invariants trước khi chạy; nếu không đạt → tool từ chối có lý do, không tự đoán.
4. **Nhãn TCP SYN** = "Flooding Attack" (không có nhãn SYN-riêng trong schema 5-lớp UAVIDS).
5. Các con số latency đo trên máy phát triển 12 nhân — chưa đo trên phần cứng đích.
6. PDT "trọng tâm đề xuất" nhưng **chưa được xác nhận áp dụng thực tế** — cần đánh giá độc lập sau khi nộp.
7. Adversarial challenge_v1 chứng minh: mô hình quá phụ thuộc PacketDropRate (Blackhole recall 87→2% khi PDR suppressed) và không phân biệt được high-rate benign vs flood (FAR=100%) → đóng góp chính của đề tài là **phương pháp chẩn đoán**, không phải accuracy cao.

---

## 10. Lệnh nhanh cho demo hội đồng

```bash
# Mở notebook chính (PyCharm / Jupyter)
# FANET_IDS_Notebook.ipynb → Run All
# Chạy lại Section 10 với dữ liệu hội đồng:
#   10.1: đổi DATA_PATH = 'path/to/committee_data.csv'
#   10.2 → 10.5: chạy lại → verdict tự động
```

---
*Gói đóng ngày 2026-11-12 · builder: `_build_ids_package.py` · bản gốc giữ nguyên tại repo.*
