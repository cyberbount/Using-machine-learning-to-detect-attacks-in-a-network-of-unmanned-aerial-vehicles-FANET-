# EXP-003 — Quét bão hòa Random Forest + RF ràng buộc tài nguyên + xuất C (đo thật trên UAVIDS-2025)

**Ngày:** 05/11/2026 | **Mã:** `scripts/exp003_rf_saturation.py` | **Dữ liệu kết quả:** `EXPERIMENTS/exp003_results.csv`, `exp003_summary.json` | **Hình:** `Bao_cao/figures/fig24_rf_saturation.png` | **C xuất:** `Bao_cao/figures/fanet_ids_rf30d8.c`
**Pipeline:** tái hiện nguyên văn cell 17–19 + 34 của `FANET_IDS_Notebook.ipynb` (seed 42, split stratified 80/20, RobustScaler).

## 1. Số đo thật (trích)

| Cấu hình | Macro-F1 | FAR % | joblib (KB) | Nút | Depth | Latency batch (µs/mẫu) |
|---|---|---|---|---|---|---|
| RF mặc định n100 | 0,9641 | 0,726 | **63.057** | 635.388 | 51 | 2,1 |
| sweep n20 | 0,9613 | 0,669 | 12.518 | 126.116 | 50 | 0,6 |
| sweep n25 | 0,9624 | 0,802 | 15.690 | 158.077 | 50 | 1,0 |
| sweep n30 | 0,9624 | 0,745 | 18.918 | 190.608 | 50 | 1,0 |
| sweep n100 | 0,9617→0,9641* | 0,726 | 63.057 | 635.388 | 51 | 2,3 |
| **n30, depth 8, leaf 5** | 0,9517 | 0,936 | **709** | 7.784 | 8 | 0,7 |
| **n25, depth 10, leaf 5** | **0,9568** | 0,840 | 1.164 | 12.383 | 10 | 0,6 |
| n30, depth 6, leaf 10 | 0,9382 | 4,451 | 249 | 2.976 | 6 | 1,0 |
| DT depth 6 (đối chứng) | 0,9342 | 1,681 | <1 | 77 | 6 | 0,1 |

\* sweep_n100 chạy lại cùng seed khớp baseline. **Xuất C (m2cgen 0.10.0):** bản n30-d8-l5 → **965 KB mã C thuần** (sinh 0,3 s) — zero-dependency, nhúng trực tiếp.

## 2. Đối chiếu tuyên bố (đề xuất nhận vào) so với số đo — QA department

| Tuyên bố được đưa vào | Số đo thật | Kết luận |
|---|---|---|
| RF mặc định 8–15 MB | **63 MB joblib / 635k nút / depth 51** | Sai bậc độ lớn (thấp hơn 4–8×) |
| Latency mặc định ~1,2 ms/mẫu | **2,1 µs/mẫu** (batch đã nóng, máy đo) | Sai ~500×; cần ghi rõ điều kiện đo (batch, CPU 12 core) |
| Bão hòa ở 25–30 cây | F1 vẫn leo 0,9624→0,9641 từ n30→n100 (+0,0017); **knee thực dụng 20–30** (chiếm 99,82% trần) | Đúng về "vùng knee", sai về "đi ngang hẳn" |
| Constrained chỉ mất <0,2% F1 | d8 mất **1,24 điểm %**; d10 mất **0,73 điểm %** | Sai; phải chọn d10 nếu giới hạn mất ≤1 điểm % |
| Constrained 300–600 KB | **709 KB (d8)** / 1.164 KB (d10); C export 965 KB | Cùng bậc nhưng lệch số |

## 3. Kết luận khoa học (trả lời RQ3, RQ5)
- **RQ3** (ngưỡng bão hòa): tăng n_estimators từ 20 lên 100 chỉ đổi +0,0028 Macro-F1 (0,9613→0,9641) trong khi cost ×5 — vùng knee **20–30 cây**; nhưng "đi ngang" không tuyệt đối.
- **RQ5** (cân bằng triển khai): phương án tối ưu đo được là **RF n25, max_depth=10, min_samples_leaf=5** — Macro-F1 0,9568 (−0,73 điểm % so trần), FAR 0,840%, joblib 1,16 MB, 12.383 nút (−98% nút), latency 0,6 µs/mẫu batch; bản C xuất được 965 KB zero-dependency. Phương án cấp cứu <250 KB: depth 8 (0,9517) hoặc DT depth-6 (0,9342, 77 nút).

## 4. Hạn chế
Latency đo batch đã nóng trên máy 12-core — không phải suy luận đơn mẫu/MCU; chỉ 1 split; m2cgen C chưa biên dịch chạy để đo latency thật của mã C; d8/d10 với leaf 5 là 2 điểm trên biên, chưa quét full grid.
