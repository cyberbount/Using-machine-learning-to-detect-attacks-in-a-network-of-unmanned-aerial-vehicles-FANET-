# Minh chứng đề tài FANET

## Mục đích

Gói tài liệu phục vụ kiểm tra phương pháp, mã nguồn và kết quả
của nhánh mô phỏng NS-3 và phát hiện UDP flooding.

Notebook benchmark UAVIDS-2025, báo cáo Word và PDF được gửi riêng.

## Cấu trúc

- 01_Ma_nguon_NS3: chương trình tạo dữ liệu, bản tích hợp và mã kiểm tra.
- 02_Script_Python: demo phát lại và demo tích hợp NS-3–Python.
- 03_Mo_hinh: mô hình XGBoost cùng cấu hình đã chọn.
- 04_Du_lieu_va_cau_hinh: train, validation, test và hồ sơ tạo dữ liệu.
- 05_Ket_qua_ngoai_tuyen: kết quả lựa chọn và đánh giá test.
- 06_Ket_qua_tich_hop: kết quả 40 kịch bản tích hợp và thời gian xử lý.
- 07_Moi_truong: phiên bản thư viện.
- SHA256SUMS.txt: mã kiểm tra tính toàn vẹn của các file trong gói.

## Thiết kế thực nghiệm

NS-3.45, năm UAV, AODV, Wi-Fi ad-hoc IEEE 802.11a.
Bộ chính gồm 200 lượt mô phỏng và 16.000 cửa sổ một giây.
Train dùng run 1–6; validation dùng run 7–8; test dùng run 9–10.
Giữ toàn bộ các kịch bản cùng run trong cùng tập.

XGBoost hiện tại dùng bảy đặc trưng quan sát tại đích.
Ngưỡng xác suất được chọn trên validation là 0,3.
Không dùng IP, tên kịch bản hoặc thời gian tuyệt đối làm đầu vào.

## Kết quả chính

XGBoost trên test có TN=2928, FP=32, FN=0, TP=240.
Accuracy=99%; Macro-F1=96,6033%; FAR=1,0811%.
Phát hiện 16/16 lượt với thời gian cảnh báo mô phỏng một giây.

Bản tích hợp chạy 40 kịch bản, 3.200 cửa sổ và 800 điểm đồng bộ.
Dự đoán khớp toàn bộ kết quả ngoại tuyến.
Các lần chạy tích hợp là kiểm tra tính nhất quán phần mềm,
không phải một bộ test độc lập mới.

## Hạn chế cần đọc cùng kết quả

Mô hình cảnh báo nhầm cả 32 cửa sổ tăng tải hợp lệ trên test.
ML chỉ ít hơn luật tốc độ một cảnh báo nhầm.
NS-3 chủ động chờ Python gửi ACK ở cuối cửa sổ.
Thời gian mô phỏng và thời gian thực đo trên máy được báo riêng.
Chưa chứng minh vận hành thời gian thực trên UAV vật lý.

## Chạy demo trên máy đang phát triển

Kích hoạt:
    cd "$HOME/projects/fanet-ids"
    source .venv/bin/activate

Chạy demo tích hợp:
    python scripts/demo_ns3_live_batchable.py --scenario s42-r9-a3-flood500

Hai kịch bản đối chứng:
    python scripts/demo_ns3_live_batchable.py --scenario s42-r9-a3-normal
    python scripts/demo_ns3_live_batchable.py --scenario s42-r9-a3-benign500

## Khi chuyển sang máy khác

Các script và manifest hiện còn tham chiếu đường dẫn của máy phát triển.
Gói này phục vụ kiểm tra minh chứng, chưa phải bộ cài chạy ngay.
Cần cài NS-3.45, thư viện Python, bố trí lại đường dẫn và các file đối chiếu.
Demo kiểm tra hiện còn cần trace gốc theo đường dẫn trong manifest.
Gói gọn này không kèm toàn bộ trace, PCAP, .venv hoặc thư mục build.

Mô hình joblib là hiện vật nhị phân; khi chạy lại nên dùng môi trường
được ghi trong requirements-selection.txt.
