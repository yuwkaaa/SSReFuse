# SSReFuse · Phiếu E8 cho người tái lập

Phiếu này **không chứa trị số tham chiếu**. Hãy tự tính và lưu kết quả trước khi
mở các tệp `expected/` hoặc `reference/`.

## 1. Vật liệu nhận

- `ssrefuse-replication-package.tar.gz` và `ssrefuse-replication-package.tar.gz.sha256`
- `sensitivity-supplement.zip` và `sensitivity-supplement.zip.sha256`

Hai mã SHA-256 cần đối chiếu (do người đóng gói cung cấp khi bàn giao):

- Gói chính: `________________________________________________________`
- Gói bổ sung: `________________________________________________________`

## 2. Môi trường

Dùng máy, máy ảo hoặc container sạch; tắt mạng sau khi đã có Python 3.13,
Bash, tar và `sha256sum`/`shasum`. Không cần GPU hay API key. Dùng tài khoản
thông thường; nếu dùng Windows, chạy trong WSL.

- Hệ điều hành / kiến trúc: `____________________________`
- Phiên bản Python: `____________________________`
- Thời điểm bắt đầu (UTC): `____________________________`

## 3. Kiểm tra gói

Trong một thư mục làm việc mới:

```sh
set -euo pipefail
umask 077
IN="$PWD/inbox"                 # chứa hai gói và hai tệp .sha256
RUN="$(mktemp -d "$PWD/e8.XXXXXXXX")"
LOG="$RUN/evidence"
mkdir "$LOG"
printf 'E8 directory = %s\n' "$RUN"

if command -v sha256sum >/dev/null 2>&1; then
  digest() { sha256sum "$@"; }
else
  digest() { shasum -a 256 "$@"; }
fi

{
  date -u '+%Y-%m-%dT%H:%M:%SZ'
  uname -smr
  python3 --version
} > "$LOG/environment.txt"

(
  cd "$IN"
  digest ssrefuse-replication-package.tar.gz sensitivity-supplement.zip
  digest -c ssrefuse-replication-package.tar.gz.sha256
  digest -c sensitivity-supplement.zip.sha256
) 2>&1 | tee "$LOG/archives.log"

tar -xzf "$IN/ssrefuse-replication-package.tar.gz" -C "$RUN"
python3 -I -m zipfile -e "$IN/sensitivity-supplement.zip" "$RUN"
(
  cd "$RUN/replication-package"
  digest -c CHECKSUMS.sha256
) > "$LOG/manifest.log" 2>&1
```

Sai khác mã băm hoặc thiếu tệp: dừng trước khi chạy mã, ghi lại và liên hệ
người đóng gói; không tự sửa gói.

## 4. Tự tính trước khi mở bảng tham chiếu

Chỉ đọc `replication-package/results/`, `replication-package/analysis/template_map.json`
và các quy tắc dưới đây. Lưu phép tính của bạn (bảng tính hoặc tệp CSV) trước khi
xem `expected/` và `sensitivity/reference/`.

- D2 dùng `d2_variant_status.csv`, A là `whole_file_generic_high`, B là
  `guard_aware_high`. Tính chênh lệch trên dữ liệu đầy đủ và khi bỏ nhóm thứ 8
  trong 12 nhóm. Nhóm của mỗi ID D2 là phần tử thứ hai trong JSON tương ứng;
  sắp tăng các giá trị phân biệt, đánh số từ 1. Loại trên cả ba ứng dụng, hai
  phương pháp và cả ba lần chạy.
- D4 dùng `d4_repeat_status.csv`, cột `status`. Tính A trừ B cho cặp
  `whole_file_with_context` và `whole_file_generic`, rồi cho cặp
  `guard_with_context` và `guard_no_context`. Bỏ lần lượt từng nhóm trong sáu
  nhóm D4 cùng cách trên.
- D5-Q dùng `d5_qwen_predictions.csv`, cột `verdict`, hai phương pháp như D2.
  Tính ba chênh lệch khi lần lượt bỏ lần chạy 1, 2, 3 ở cả hai phương pháp.
- Nhãn chuẩn: `vulnerable` là dương, `safe` là âm. Chỉ tính TP, FP, FN, TN cho
  kết luận xác định. Tách câu trả lời chưa xác định hoặc lỗi cú pháp thành U+
  hoặc U− theo nhãn chuẩn; đếm mỗi dòng đúng một lần.
- F1 = 2TP / (2TP + FP + FN + U+); F1_ai = 2TP / (2TP + FP + FN + U+ + U−).
  Tính từng lần chạy, lấy trung bình các lượt còn lại của từng phương pháp rồi
  lấy A trừ B. Giữ số chưa làm tròn để tính; không gộp bảng đếm giữa các lượt.
- Bỏ một ứng dụng: loại toàn bộ mẫu của ứng dụng đó khỏi cả hai phương pháp.
- Ghi kết quả tự tính vào `$RUN/evidence/manual.csv` (hoặc bảng tính tương
  đương) với tối thiểu các cột `comparison,axis,omit,metric,mean_A,mean_B,delta,notes`.

## 5. Chạy hai bước kiểm tra tự động

```sh
set -euo pipefail
LOG="$RUN/evidence"
SECONDS=0
if (
  cd "$RUN/replication-package" || exit 1
  python3 -B analysis/verify_offline.py --root .
) > "$LOG/base.log" 2>&1; then base_rc=0; else base_rc=$?; fi
printf 'base_exit=%s base_seconds=%s\n' "$base_rc" "$SECONDS" > "$LOG/run.txt"
SECONDS=0
if python3 -I "$RUN/sensitivity/verify_sensitivity.py" \
    --package "$RUN/replication-package" --output "$RUN/recomputed" \
    > "$LOG/supplement.log" 2>&1; then supp_rc=0; else supp_rc=$?; fi
printf 'supplement_exit=%s supplement_seconds=%s\n' "$supp_rc" "$SECONDS" >> "$LOG/run.txt"
date -u '+%Y-%m-%dT%H:%M:%SZ' >> "$LOG/run.txt"
cat "$LOG/run.txt"
tail -n 12 "$LOG/base.log"
cat "$LOG/supplement.log"
test "$base_rc" -eq 0
test "$supp_rc" -eq 0
grep -q '^OFFLINE VERIFICATION PASSED' "$LOG/base.log"
grep -q '^SENSITIVITY PASSED FROM PACKAGE' "$LOG/supplement.log"
```

Ngoài ra có thể kiểm tra nhanh gói bổ sung từ số đếm tổng hợp:

```sh
python3 -I "$RUN/sensitivity/verify_sensitivity.py" --counts-only --output "$RUN/reduced"
```

Kỳ vọng `COUNTS-ONLY CHECK PASSED`. Chế độ này chỉ xác nhận phép tính bảng từ số
đếm tổng hợp, chưa kiểm tra cách chọn mẫu và chia nhóm từ dữ liệu từng quan sát.

Sau khi đã lưu phép tính riêng, mở `replication-package/expected/` và
`sensitivity/reference/` để đối chiếu. Ghi mọi sai khác trước khi liên hệ người
đóng gói; không sửa dữ liệu tham chiếu.

## 6. Biên bản

| Trường | Người chạy điền |
|---|---|
| Mã đợt, mã người chạy, ngày giờ UTC bắt đầu/kết thúc | |
| Vai trò trong nghiên cứu; có viết script hoặc đóng gói không | |
| Đã xem kết quả trước khi tự tính chưa; chốt phép tính lúc nào | |
| Hệ điều hành, kiến trúc, Python, máy sạch và tình trạng mạng | |
| Tên và SHA-256 hai gói đã thực sự chạy | |
| Tên hoặc SHA-256 PDF đã đối chiếu (nếu có) | |
| Kết quả kiểm tra hai gói và bảng kê tệp bên trong | |
| Mã thoát, thời gian, thông báo cuối của từng trình kiểm tra | |
| Số bảng chính, bảng trung gian, SVG khớp, đối chiếu D3 | |
| Tổng số dòng counts, folds, summary và đối chiếu bảng LaTeX | |
| Sai lệch lớn nhất từ phép tính riêng và số ô đã kiểm | |
| Thời gian chuẩn bị, tự tính, chạy máy, tổng thời gian | |
| Số lần cần trợ giúp, nội dung, thời điểm, kết quả sau trợ giúp | |
| Phạm vi chưa xác minh, sai khác còn mở, đường dẫn bằng chứng nội bộ | |
| Kết luận của người chạy, ngày và chữ ký lưu nội bộ | |

| Phép tính riêng | Giá trị tự tính | Giá trị tham chiếu | Sai lệch tuyệt đối | Trạng thái |
|---|---:|---:|---:|---|
| D2 đủ mẫu, Δ F1 | | | | |
| D2 bỏ nhóm 8, Δ F1 | | | | |
| D2 bỏ nhóm 8, Δ F1_ai | | | | |
| D4-W, Δ F1 nhỏ nhất và số lần dương | | | | |
| D4-G, Δ F1 nhỏ nhất và số lần dương | | | | |
| D5-Q, Δ F1 khi bỏ lượt 1, 2, 3 | | | | |

| Lần thử | Bước, tệp, lệnh | Mong đợi | Thực tế | Trợ giúp hoặc sửa đổi | Gói chạy lại và kết quả |
|---|---|---|---|---|---|
| 1 | | | | | |

- [ ] Tôi đã lưu phép tính riêng và log gốc; ghi rõ các bước đã xem đáp án trước.
- [ ] Tôi đã đối chiếu đúng hai gói ghi ở trên và không sửa tệp tham chiếu.
- [ ] Tôi đã báo cáo mọi sai khác, kể cả các lỗi đã sửa sau lần đầu.

Tiêu chí số học nội bộ: với phép tính riêng chưa làm tròn, sai số tuyệt đối tối
đa so với `folds.csv`/`summary.csv` là `1e-6`; bảng in làm tròn đến ba chữ số
thập phân. Hai trình kiểm tra tệp vẫn phải khớp từng byte.

Lưu bản có tên, chữ ký, log gốc và trao đổi hỗ trợ trong nội bộ; bản công khai
chỉ cần mã người chạy, môi trường, thời gian, phạm vi, số lần thử và sai khác đã
xử lý.
