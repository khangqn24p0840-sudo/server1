# ScamShield VN Server

Máy chủ cho mục **☁️ Tài khoản & đồng bộ** của app ScamShield: đăng ký/đăng nhập, phân tích AI,
danh sách số lừa đảo cộng đồng, thống kê ẩn danh (chỉ khi người dùng đồng ý) và khảo sát.

## 1. Chạy thử trên máy (không cần Docker)

    # Windows PowerShell
    Copy-Item .env.example .env
    # Mở .env, điền GROQ_API_KEY, GEMINI_API_KEY và ADMIN_KEY
    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe server.py

    # macOS/Linux: cp .env.example .env; python -m pip install -r requirements.txt; python server.py

    # Kiểm tra: mở http://localhost:8000/health

## 2. App yêu cầu HTTPS, chọn một cách

**A. Không có tên miền, để thử nhanh** (Cloudflare Tunnel, miễn phí):

    cloudflared tunnel --url http://localhost:8000

Lệnh sẽ in ra một địa chỉ dạng `https://xxxx.trycloudflare.com`. Dán địa chỉ đó vào ô
"Địa chỉ máy chủ" trong app. (Địa chỉ đổi mỗi lần chạy lại, chỉ dùng để thử.)

**B. Chạy lâu dài trên VPS** (có tên miền trỏ về VPS):

    cp .env.example .env        # cấu hình GROQ_API_KEY, GEMINI_API_KEY và ADMIN_KEY
    # nếu cần: thêm VIRUSTOTAL_API_KEY
    # sửa tên miền trong Caddyfile
    docker compose up -d --build

Caddy tự cấp chứng chỉ HTTPS. Địa chỉ cần nhập vào app: `https://ten-mien-cua-ban`.

## 3. ML TFLite: phát hành model để app tự cập nhật

Server Flask chính cũng cung cấp model ML, không cần chạy `ml/model_server.py` riêng.

Các endpoint công khai:
- `GET /api/model/manifest` — version, SHA-256, kích thước.
- `GET /api/model/scam_text.tflite` — file TFLite.

Đặt model ngoài APK vào `data/models/` (hoặc thư mục từ `MODEL_DIR`).

Sau khi huấn luyện trên máy tính:

    python publish_model.py --model ../ml/exports/scam_text.tflite --version 2

Lần sau tăng version lên 3, 4, 5... App sẽ kiểm tra version khi mở/quay lại ứng dụng và tải model mới nếu version cao hơn. App tự kiểm tra model trước khi kích hoạt; nếu cập nhật thất bại, model đang dùng vẫn được giữ.

Có thể upload trực tiếp qua API quản trị:

    curl -X POST https://DIACHI/admin/model/publish \
      -H "X-Admin-Key: KHOA" \
      -F "version=2" \
      -F "model=@../ml/exports/scam_text.tflite"

Chỉ dùng HTTPS khi kết nối từ điện thoại. Nếu chỉ chạy `python server.py` trên máy tính để thử, dùng Cloudflare Tunnel hoặc hạ tầng HTTPS tương đương.

## 4. Cấu hình AI

Server chỉ sử dụng hai nhà cung cấp mô hình ngôn ngữ theo thứ tự cố định:

1. **Groq là AI chính**. Model mặc định: `qwen/qwen3.8-27b`.
2. **Gemini là AI dự phòng duy nhất**. Server chỉ gọi Gemini khi Groq lỗi, hết hạn mức, timeout hoặc không trả đúng định dạng mà endpoint yêu cầu. Model mặc định: `gemini-3.6-flash`; model dự phòng nội bộ của Gemini là `gemini-3.8-flash`.

Không còn lựa chọn chuyển qua nhà cung cấp LLM khác. PhoBERT NEW_1307 V5 (nếu được cấu hình) cùng Groq/Gemini tham gia đối chiếu rủi ro trong tính năng Theo dõi chat. PhoBERT không thể tự tạo cảnh báo đỏ; trong trường hợp hai mô hình cùng xác nhận một yêu cầu nhạy cảm hiện tại từ đối phương tới người dùng, kèm ít nhất hai dấu hiệu áp lực/giữ bí mật/ngăn xác minh, PhoBERT có thể nâng kết quả thấp lên mức cảnh báo cần chú ý (45/100). Cảnh báo rủi ro cao vẫn cần điểm cao từ LLM. Khi cả Groq và Gemini không trả kết quả hợp lệ, API báo chưa phân tích được; không tự gán kết quả an toàn.

Trong file `.env`:

```env
GROQ_API_KEY=...
GROQ_MODEL=qwen/qwen3.8-27b

GEMINI_API_KEY=...
GEMINI_MODEL=gemini-3.6-flash
GEMINI_FALLBACK_MODEL=gemini-3.8-flash
AI_TIMEOUT_SEC=30
```

Không đưa API key vào APK hoặc GitHub. Đăng ký ChatGPT/Gemini trên ứng dụng tiêu dùng không tự động cấp API key hay hạn mức API.

**Lưu ý về Gemini:** quyền truy cập phụ thuộc trạng thái dự án Google AI Studio/Cloud và model mà API key được cấp. Nếu Gemini 3.6 Flash trả 403/404, kiểm tra chi tiết quyền truy cập và model; server thử model Gemini dự phòng nhưng không thể vượt qua giới hạn quyền ở cấp tài khoản/dự án.

### Cách hoạt động

1. Gửi yêu cầu tới Groq trước.
2. Nếu Groq lỗi hoặc trả kết quả không đúng schema, thử Gemini.
3. Nếu Gemini cũng lỗi, lưu lý do lỗi đã lọc thông tin bí mật và trả trạng thái chưa phân tích được.
4. Không có bộ quy tắc cục bộ nào được dùng để giả lập kết quả AI khi hai dịch vụ đều lỗi.

## PhoBERT NEW_1307 V5 FP32 — tín hiệu phụ cho Theo dõi chat

Server Flask chính giữ nhẹ và **không nạp PyTorch/Transformers**. PhoBERT chạy như một dịch vụ inference riêng trên Colab hoặc VPS đủ RAM. Chỉ endpoint `POST /api/monitor/conversation` gọi PhoBERT, sau khi tài khoản đã bật đồng ý theo dõi chat.

Trong file `.env` của server Flask:

```env
PHOBERT_URL=https://DIA_CHI_HTTPS_CUA_DICH_VU_PHOBERT
PHOBERT_API_KEY=CHUOI_BI_MAT_NGAU_NHIEN_TREN_32_KY_TU
PHOBERT_TIMEOUT_SEC=20
```

- Server gửi cùng nhóm tối đa 12 tin nhắn đã được người dùng đồng ý phân tích tới `POST /predict`, dùng Bearer token.
- PhoBERT dự đoán nhãn hội thoại, ý định, hành động và các cờ ngữ cảnh; Groq/Gemini phân tích diễn biến, thời điểm, vai trò người nói và hành động được yêu cầu. Server hợp nhất hai kết quả: chỉ nâng lên cảnh báo cần chú ý (45/100) khi PhoBERT có độ tin cậy cao, xác định yêu cầu hiện tại từ đối phương với người dùng, LLM cũng xác nhận ngữ cảnh đó, hành động nhạy cảm khớp và có ít nhất hai cờ áp lực/giữ bí mật/ngăn xác minh đạt ngưỡng. Liên kết chia sẻ thông thường, lời kể quá khứ, câu trích dẫn hoặc một nhãn PhoBERT đơn lẻ không đủ để nâng cảnh báo.
- Nếu PhoBERT mất kết nối, trả sai schema hoặc timeout, server tiếp tục gọi LLM và trả `phobert_status="unavailable"`; không coi lỗi mô hình là kết quả an toàn.
- `GET /health` và `GET /admin/ai-status` chỉ báo `phobert_ai.available=true` khi endpoint inference xác nhận đã nạp đúng `NEW_1307_V5_FP32`. Có URL và API key chưa có nghĩa là mô hình đã chạy.

### Chạy dịch vụ PhoBERT riêng

1. Đặt checkpoint FP32 `PhoBERT_Merged_1307_V5_MessageLocal_Run1` vào thư mục riêng, mặc định `data/phobert_new1307_v5/`. Thư mục cần có `best_model.pt`, `model_config.json`, `config.json`, `vocab.txt` và `bpe.codes`.
2. Dùng đúng checkpoint NEW_1307 V5 contextual đã xác minh. Dịch vụ kiểm tra SHA-256 checkpoint và cấu hình epoch/kiến trúc trước khi nạp; không dùng NEW_1259, bản INT8 hoặc `scam_text.tflite` thay thế.
3. Chuẩn bị Java và thư mục VnCoreNLP word-segmentation tại `data/VnCoreNLP/`.
4. Cài PyTorch phù hợp môi trường trước, sau đó cài các gói:
   `pip install -r requirements-phobert.txt`.
5. Đặt các biến môi trường riêng của tiến trình PhoBERT: `PHOBERT_MODEL_DIR`, `PHOBERT_VNCORENLP_DIR`, `PHOBERT_API_KEY` (ít nhất 32 ký tự), `PHOBERT_HOST` và `PHOBERT_PORT`. Chạy `python phobert_inference_service.py` trên cổng mặc định 8765; công khai qua HTTPS reverse proxy/tunnel.
6. Dùng cùng `PHOBERT_API_KEY` và URL HTTPS ở file `.env` của server Flask, rồi khởi động lại server.

**Tài nguyên và quyền riêng tư:** checkpoint FP32 khoảng 580 MB, ngoài ra còn RAM cho PyTorch, tokenizer và VnCoreNLP. Không nên chạy chung tiến trình này trên máy Windows 8 GB đang thiếu RAM; ưu tiên Colab/VPS riêng. Khi bật kết nối, transcript đã được người dùng đồng ý phân tích được gửi thêm tới dịch vụ PhoBERT từ xa. Dịch vụ mẫu chỉ xử lý trong bộ nhớ, không lưu transcript; chỉ dùng HTTPS, giữ khóa Bearer bí mật và tắt `PHOBERT_URL` khi không dùng.

---

### Quét URL trong chat qua VirusTotal

Android chỉ gửi URL khi người dùng đã bật riêng quyền VirusTotal và đã đăng nhập. Server cung cấp
`POST /api/scan/url` (Bearer token), nhận `{"url":"https://example.com/path"}` và dùng
`VIRUSTOTAL_API_KEY` ở phía server; không nhúng khóa vào APK.

```env
VIRUSTOTAL_API_KEY=KHOA_VIRUSTOTAL_CUA_BAN
VIRUSTOTAL_TIMEOUT_SEC=12
```

Server dùng API v3: trước tiên lấy báo cáo URL đã có; nếu chưa có thì gửi URL để phân tích và trả
`verdict="pending"`. Bản Android trên nhánh thử nghiệm tự kiểm tra lại một lần sau 10 giây; server giữ
mã phân tích cùng fingerprint URL trong bộ nhớ tạm để truy xuất kết quả. Không lưu URL thô vào SQLite,
dashboard hoặc log. Giới hạn toàn server tối đa 4 lời gọi VirusTotal/phút để tránh vượt quota API công khai.

**Lưu ý quyền riêng tư:** VirusTotal cho biết IoC được gửi hoặc truy vấn qua API có thể được thêm vào
tập dữ liệu VirusTotal và chia sẻ với cộng đồng. Không gửi link chứa mã đăng nhập, token phiên, OTP,
email cá nhân hoặc thông tin riêng tư. App có bộ lọc URL nhạy cảm và công tắc đồng ý riêng; người dùng
có thể tắt tính năng này. Kết quả "chưa phát hiện" không chứng minh URL chắc chắn an toàn.

### API phân tích ngữ cảnh hội thoại

`POST /api/monitor/conversation` yêu cầu đăng nhập và nhận tối đa 12 tin nhắn thuộc **một cuộc trò chuyện đã chọn**.
Các trường cũ `sender`, `text`, `timestamp` vẫn được chấp nhận. Bản Android mới gửi thêm vai trò người nói và thông tin nguồn:

```json
{
  "messages": [
    {
      "sender": "Bạn",
      "sender_role": "SELF",
      "sender_confidence": 0.82,
      "source": "accessibility",
      "text": "Mình đang tìm hiểu việc online",
      "timestamp": null,
      "observed_at": 1794900000000
    },
    {
      "sender": "Đối phương",
      "sender_role": "OTHER",
      "sender_confidence": 0.82,
      "source": "accessibility",
      "text": "Bạn cần nạp tiền để kích hoạt",
      "timestamp": null,
      "observed_at": 1794900005000
    }
  ]
}
```

`sender_role` nhận `SELF`, `OTHER` hoặc `UNKNOWN`; `sender_confidence` là độ chắc chắn 0–1.
Với Accessibility, `timestamp` phải để `null` nếu Android chỉ biết lúc nhìn thấy bong bóng; `observed_at` là thời điểm ghi nhận,
không phải thời điểm người gửi thực sự gửi tin. Client cũ không gửi các trường mới vẫn được hỗ trợ; server sẽ mặc định vai trò `UNKNOWN`.

Kết quả trả về gồm `risk_score`, `risk_level`, `intent`, `temporal_context`, `actor`, `target`,
`requested_action`, `summary`, `evidence`, `recommended_action`, `confidence` và `conversation_memory`.
AI phải phân biệt việc kể lại chuyện cũ, trích dẫn, hỏi tìm hiểu và yêu cầu đang diễn ra; nếu không đủ thông tin về người nói,
AI cần hạ độ tin cậy thay vì tự đoán. App lưu bộ nhớ thread ở thiết bị và gửi lại ở lần phân tích sau; server không lưu transcript
hoặc bộ nhớ hội thoại. Endpoint giới hạn 12 yêu cầu/phút/tài khoản và transcript tối đa 6.000 ký tự.
Trước khi gửi hội thoại, Android gọi `POST /api/monitor/consent` với `{"enabled":true}` sau khi người dùng bật tính năng;
khi tắt tính năng, app gửi `{"enabled":false}`. Server lưu lựa chọn theo tài khoản và trả HTTP 403 cho
`/api/monitor/conversation` nếu chưa bật đồng ý. API đồng ý yêu cầu đăng nhập.
Nguồn `screen` của app được chuẩn hóa thành `accessibility`, còn `social` thành `notification`;
các nguồn `accessibility`, `notification`, `sms` và `legacy` cũng được chấp nhận.

Các endpoint `/api/chat`, `/api/analyze/text` và `/api/analyze/media` giữ nguyên giao thức hiện tại.
Kết quả AI là chỉ báo rủi ro, không phải kết luận chắc chắn.

## Phân tích ảnh và khung hình video

- `POST /api/analyze/media`: gửi ảnh tới Groq để đánh giá dấu hiệu bất thường; nếu Groq lỗi, server thử Gemini. Ảnh chỉ được xử lý trong bộ nhớ, không ghi vào cơ sở dữ liệu. Nếu cả hai AI lỗi, kết quả là `uncertain`, không kết luận ảnh an toàn.
- `POST /api/analyze/video`: nhận chuỗi khung hình đã lấy mẫu, kiểm tra định dạng/thứ tự/dung lượng rồi gửi các khung hình tới Groq; Gemini là dự phòng. Đây là phân tích hình ảnh rời rạc, **không phải mô hình deepfake chuyên dụng**, không phân tích âm thanh hay chuyển động liên tục và không xác thực danh tính người gọi.
- Khi không đủ bằng chứng, kết quả phải là chưa xác minh.

## Tra cứu ngân hàng

Các endpoint cũ `/api/bank/list` và `/api/bank/lookup` được giữ lại để ứng dụng cũ nhận phản hồi HTTP 410. Server không gọi dịch vụ tra cứu ngân hàng bên ngoài.

## 4a. Trang quản trị và giám sát AI

Lịch sử chi tiết dashboard AI lưu tối đa 500 sự kiện trong 30 ngày. Mỗi bản ghi chỉ có loại tính năng,
trạng thái, thời gian, thời lượng, bản xem trước yêu cầu đã che số điện thoại, email, dãy số dài,
trường OTP/mật khẩu và tham số truy vấn URL, cùng nhà cung cấp/model thực tế và lý do lỗi. Với Theo dõi chat, chỉ lưu số lượng/
kích thước tin nhắn; không lưu transcript. Ảnh không được lưu. Quản trị viên có thể xóa lịch sử trong dashboard.


Mở `/admin` từ chính máy chạy server và đăng nhập bằng `ADMIN_KEY`.
Mục **AI & Hệ thống** hiển thị Groq là AI chính, Gemini là dự phòng, trạng thái nạp PhoBERT NEW_1307 V5, model, thời điểm gọi gần nhất,
lượt thành công/thất bại riêng cho **Theo dõi chat** và **Chatbot thông thường**,
thời điểm server khởi động và tình trạng file TFLite. Thời gian hiển thị theo múi giờ Việt Nam.
Số liệu lời gọi AI chỉ được giữ trong bộ nhớ của tiến trình server và đặt lại khi khởi động lại;
không lưu transcript, nội dung hội thoại hay API key vào bảng giám sát.

## 4. Quản lý danh sách số lừa đảo cộng đồng

Dùng header `X-Admin-Key` (giá trị `ADMIN_KEY`). Số được tự chuẩn hóa về dạng `+84...`.

    # thêm số
    curl -X POST https://DIACHI/admin/blocklist -H "X-Admin-Key: KHOA" \
         -H "Content-Type: application/json" \
         -d '{"numbers":["0901234567","+84 28 3822 1234"],"source":"tu-bao-cao"}'

    # xóa một số
    curl -X DELETE https://DIACHI/admin/blocklist/0901234567 -H "X-Admin-Key: KHOA"

    # thống kê (số tài khoản, số trong danh sách, thống kê cảnh báo ẩn danh)
    curl https://DIACHI/admin/stats -H "X-Admin-Key: KHOA"

Trong app: đăng nhập rồi bấm nút tải danh sách, app sẽ báo "Đã thêm N số lừa đảo từ cộng đồng".


## 4c. Cộng đồng: bảng cảnh báo trực tiếp + bình luận công khai

- **Xem không cần đăng nhập** (bảng "Cảnh Báo Nổi Bật" trên Trang chủ và tab Cộng đồng). **Đăng bài, thích, bình luận, báo cáo cần đăng nhập.**
- App hỏi server "có gì mới không" mỗi 8 giây (bảng tin) và 5 giây (trang chi tiết), chỉ khi màn hình đang mở.
  Nếu không có thay đổi, server trả về rất gọn (tham số `rev`), nên nhẹ cho cả máy bạn lẫn gói ngrok miễn phí.
- Mỗi cảnh báo có: chủ đề (Ngân hàng, Mạng xã hội, Điện thoại, Việc làm, Khác), mức độ (Thấp, Trung bình, Cao), tiêu đề, nội dung (5–1000 ký tự).
- **Tên tác giả do server quyết định** (lấy từ "Tên hiển thị" của tài khoản), app không tự khai được. Tên 2–24 ký tự và
  bị chặn nếu giả danh: admin, quản trị, ScamShield, công an, hỗ trợ, chính thức…
- Giới hạn: 5 bài/phút và 20 bài/ngày, 8 bình luận/phút và 100 bình luận/ngày cho mỗi tài khoản.
- Bài hoặc bình luận bị **3 người khác nhau báo cáo** sẽ tự ẩn (đổi bằng biến `REPORT_HIDE`).
- Trang `/admin` có thêm tab **Bình luận** và form **Đăng cảnh báo chính thức** (nhãn "CHÍNH THỨC", tác giả ScamShield).
  Nên đăng vài cảnh báo thật đã kiểm chứng để bảng tin không trống lúc đầu.
- Nội dung công khai: hãy xem tab Bài đăng và Bình luận thường xuyên, vì bài có thể chứa số điện thoại hay tên người.
- Bản cập nhật tự nâng cấp CSDL cũ (thêm cột, thêm bảng), không mất dữ liệu.


## 4d. Dashboard (tab "Tổng quan" trong /admin)

Mở `http://127.0.0.1:8000/admin`, tab **Tổng quan** hiện đầu tiên. Gồm: số tài khoản, bài đăng, bình luận, số bị chặn (kèm số mới hôm nay),
biểu đồ 7/14/30 ngày (tài khoản mới, bài đăng, bình luận, cảnh báo ẩn danh), cảnh báo theo chủ đề, cảnh báo từ máy người dùng theo loại,
hàng chờ cần xử lý (bài và bình luận bị ẩn hoặc bị báo cáo, bấm "Xem" để nhảy sang tab tương ứng), người đóng góp nhiều nhất và đăng ký gần đây.
Tự làm mới mỗi 30 giây khi tab đang mở. Giờ theo múi giờ của máy chạy server. Dữ liệu chỉ có trong trang quản trị (mở được từ chính máy server).

Muốn phân tích sâu hơn (biểu đồ tự thiết kế, truy vấn tùy ý): dùng Metabase hoặc Grafana nối thẳng vào file `data/scamshield.db`.
Chỉ nên cấp quyền ĐỌC, vì file chứa email người dùng.


## 4e. Tin báo chí (đọc RSS của các báo)

Server tự tải RSS của các báo định kỳ (mặc định 30 phút, biến `NEWS_INTERVAL_MIN`), chỉ giữ bài có từ khóa liên quan lừa đảo
(lừa đảo, giả mạo, mạo danh, chiếm đoạt, OTP, phishing, deepfake, mã độc…), phân loại chủ đề, bỏ trùng, và chỉ lưu
**tiêu đề, tóm tắt tối đa 240 ký tự, tên báo, ngày đăng và liên kết**. App hiện thành thẻ "📰 TIN BÁO" trong bảng Cảnh Báo Nổi Bật
(có ô lọc "📰 Báo chí"); bấm vào thì mở **bài gốc** trên trình duyệt. Không lưu toàn văn, không lưu ảnh.

- Nguồn mặc định: VnExpress (Pháp luật, Số hóa), Tuổi Trẻ (Tin mới), Thanh Niên (Trang chủ). Địa chỉ lấy từ danh bạ RSS công khai.
  Tab **Tin báo chí** trong `/admin` cho phép thêm, tắt, xóa nguồn, xem kết quả lần tải gần nhất (nguồn lỗi sẽ hiện chữ "Lỗi: ..."),
  bấm "Tải tin ngay" để chạy ngay, ẩn hoặc xóa từng bài không phù hợp.
- **Điều khoản:** mỗi báo có điều khoản dùng RSS riêng (ví dụ có báo chỉ cho phép cá nhân/tổ chức phi lợi nhuận và yêu cầu ghi rõ nguồn).
  Bạn tự chịu trách nhiệm đọc điều khoản và tắt nguồn nếu báo không cho phép. Nếu app có thu phí hoặc quảng cáo, hãy xin phép báo trước.
- An toàn: chỉ nhận địa chỉ http/https, từ chối địa chỉ nội bộ (localhost, 192.168.x.x…) kể cả khi bị chuyển hướng, giới hạn 2 MB mỗi nguồn,
  chặn XML độc hại, giữ tối đa 60 ngày (`NEWS_KEEP_DAYS`).
- Tắt hẳn tính năng tự tải: đặt `NEWS_ENABLED=false`. Máy chạy server cần có Internet.
- Bộ lọc từ khóa chỉ là chỉ báo: đôi khi lọt bài không liên quan (ví dụ "giả mạo giấy tờ"), hãy ẩn bài đó trong tab Tin báo chí.

## 4f. Chat gia đình (nhóm riêng, đồng bộ nhiều điện thoại)

Chat gia đình dùng tài khoản ScamShield hiện có. Mỗi thành viên đăng nhập bằng tài khoản riêng; người tạo nhóm là trưởng nhóm. Thành viên trong nhóm có thể tạo mã mời để người thân nhập vào tham gia.

Các API đều yêu cầu `Authorization: Bearer <token>`:
- `GET /api/family/chats`: danh sách nhóm, số thành viên, tin nhắn cuối và số tin chưa đọc.
- `POST /api/family/chats`: tạo nhóm, body `{"name":"Gia đình mình"}`.
- `POST /api/family/chats/join`: tham gia bằng body `{"invite_code":"..."}`.
- `POST /api/family/chats/{id}/invite`: tạo mã mời ngẫu nhiên, hết hạn sau 7 ngày, tối đa 20 lượt. Database chỉ lưu SHA-256 của mã.
- `GET /api/family/chats/{id}/members`: danh sách thành viên.
- `GET /api/family/chats/{id}/messages?limit=50`: tải lịch sử tin nhắn và cập nhật mốc đã đọc.
- `POST /api/family/chats/{id}/messages`: gửi body `{"body":"..." }`, tối đa 2.000 ký tự.
- `POST /api/family/chats/{id}/leave`: rời nhóm; nếu trưởng nhóm rời, quyền trưởng nhóm chuyển cho thành viên vào sớm nhất.
- `DELETE /api/family/chats/{id}`: chỉ trưởng nhóm được xóa nhóm và toàn bộ lịch sử.

**Quyền riêng tư và giới hạn:** máy chủ kiểm tra membership ở từng lần đọc/gửi; người ngoài nhóm nhận 404. Giới hạn 30 tin/phút và 1.000 tin/ngày cho mỗi tài khoản. App Android hiện đồng bộ bằng cách hỏi máy chủ định kỳ khoảng 6 giây khi phòng chat đang mở.

Tin nhắn được lưu trong SQLite để đồng bộ giữa các thiết bị. Nội dung truyền qua HTTPS nhưng **chưa có mã hóa đầu cuối (E2EE)**; người vận hành máy chủ có thể truy cập dữ liệu lưu trữ. Không gửi OTP, mật khẩu, thông tin thẻ hoặc dữ liệu riêng tư nhạy cảm vào nhóm. Sao lưu thư mục `data/` theo chính sách bảo mật của bạn.

## 5. Dùng trong app

1. Mở mục "Tài khoản & đồng bộ", nhập địa chỉ máy chủ `https://...`
2. Nhập email + mật khẩu (từ 8 ký tự) → **Đăng ký** (lần đầu) hoặc **Đăng nhập**.
3. Khi chỉ dùng cho mình, đặt `ALLOW_REGISTRATION=false` sau khi đã tạo tài khoản.

## Bảo mật và quyền riêng tư

- Mật khẩu được băm (không lưu bản gốc); đăng nhập bằng token 30 ngày.
- Server **không ghi lại nội dung** tin nhắn/ảnh đã phân tích.
- Thống kê chỉ lưu khi bật đồng ý; tắt đồng ý hoặc "Xóa tài khoản" sẽ xóa dữ liệu liên quan.
- Có giới hạn tần suất cơ bản theo IP/tài khoản. Hãy đặt `ADMIN_KEY` dài, khó đoán.
- Dữ liệu nằm trong thư mục `data/` (SQLite), nhớ sao lưu.

## 6. Trang quản lý tài khoản (trình duyệt)

Chạy server rồi mở **http://localhost:8000/admin** trên chính máy chạy server, nhập `ADMIN_KEY`.
Xem/tìm tài khoản, khóa/mở khóa (khóa xong người dùng bị đăng xuất ngay), đặt lại mật khẩu
(để trống = tự sinh mật khẩu tạm), xóa tài khoản, quản lý danh sách số lừa đảo và xem khảo sát.

Mặc định `ADMIN_LOCAL_ONLY=true`: trang và API quản trị **không mở được qua ngrok/tunnel/internet**, chỉ
mở từ localhost. Trên VPS (qua Caddy), hãy dùng SSH tunnel (`ssh -L 8000:localhost:8000 user@vps`, rồi mở
localhost:8000/admin, cần publish cổng 8000 của api) hoặc đặt `ADMIN_LOCAL_ONLY=false` kèm `ADMIN_KEY` thật dài.

## 7. Cộng đồng (bài đăng)

Trong app có tab **Cộng đồng**: người dùng đã đăng nhập xem, đăng bài (5–1000 ký tự, 3 mục: Cảnh báo / Hỏi đáp /
Kinh nghiệm), thích, báo cáo và xóa bài của mình. Giới hạn: 5 bài/phút, 20 bài/ngày mỗi tài khoản.
Bài có từ `REPORT_HIDE` (mặc định 3) người báo cáo sẽ tự ẩn. Vào **/admin → tab Bài đăng** để Ẩn/Hiện lại hoặc Xóa.
Xóa tài khoản thì bài của tài khoản đó cũng bị xóa. Bài đăng hiển thị công khai cho mọi người dùng.