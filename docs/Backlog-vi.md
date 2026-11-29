# Backlog

Việc còn treo và đề xuất của thư viện. Mỗi mục: vấn đề, vị trí, vì sao nên làm, ngày ghi. Xử lý xong thì xoá mục trong cùng commit.

### [Cao] Dispose stream TLS trong khi thread khác đang ở trong lệnh native (use-after-free GCHandle)

- **Vấn đề**: `ImpersonatedTlsStream.Dispose` gọi `TlsClose` rồi `_bridge.Dispose()` (giải phóng `GCHandle`) mà không chờ lệnh `TlsRead`/`TlsWrite` đang chạy trên thread khác. HTTP/2 luôn có vòng đọc chạy song song; `Http2Connection.Fault`/`Dispose` gọi `_stream.Dispose()` trong khi vòng đọc (hoặc lượt ghi frame) còn kẹt trong native. Hủy request cũng vậy: `CancellableOp` trả `OperationCanceledException` ngay khi token hủy, lệnh native vẫn còn chạy, người gọi dispose stream tiếp. Callback `ReadCb`/`WriteCb` gọi `GCHandle.FromIntPtr` trên handle đã free là hành vi không xác định (có thể crash process).
- **Vị trí**: `TqkLibrary.TlsClient/Native/ImpersonatedTlsStream.cs:235-255`, `TqkLibrary.TlsClient/Native/TransportBridge.cs:34-39`, `TqkLibrary.TlsClient/Native/TransportBridge.cs:88-91`, `TqkLibrary.TlsClient/Native/Helpers/CancellableOp.cs:19-30`, `TqkLibrary.TlsClient/Http2/Http2Connection.cs:414`, `TqkLibrary.TlsClient/Http2/Http2Connection.cs:681`.
- **Vì sao**: crash native/hỏng bộ nhớ khi mạng lỗi hoặc request bị hủy, là đường chạy thường gặp. Cần đếm số lệnh native đang chạy (hoặc khoá) và chỉ `TlsClose`/free `GCHandle` khi không còn lệnh nào.
- **Ngày ghi**: 2026-11-30

### [Cao] Tự gửi lại request không idempotent và body đã bị đọc khi gặp IOException

- **Vấn đề**: `SendCoreAsync` thử lại tối đa 3 lần với mọi `IOException`, không xét method (POST/PATCH...) và không xét request đã tới server hay chưa. Lượt HTTP/2 chỉ cần kết nối hết dùng được là thử lại; lượt kết nối mới (bước 3) thử lại cả khi lỗi xảy ra sau khi đã gửi xong. `HttpContent` dạng stream đã bị đọc ở lần đầu nên lần gửi lại có thể mang body rỗng/cụt.
- **Vị trí**: `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:121-147`.
- **Vì sao**: có thể tạo đơn/thanh toán trùng phía server, hoặc gửi body sai. Chỉ nên thử lại khi chắc request chưa được gửi (vd kết nối pool cũ chết trước khi ghi xong header) hoặc method idempotent và content buffer được.
- **Ngày ghi**: 2026-11-30

### [Vừa] Kết nối HTTP/2 bị rò khi EnableConnectionReuse = false

- **Vấn đề**: khi tắt reuse, kết nối h2 mới không được lưu vào `_h2` và chỉ bị `Dispose` khi gửi lỗi. Gửi thành công thì không ai dispose: `OnStreamConsumerDisposed` chỉ trả slot stream, không đóng kết nối, nên socket + vòng đọc nền sống tới khi server đóng.
- **Vị trí**: `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:170-186`, `TqkLibrary.TlsClient/Http2/Http2Connection.cs:437-450`.
- **Vì sao**: mỗi request mở một socket không bao giờ đóng phía client, cạn socket/thread khi tải cao.
- **Ngày ghi**: 2026-11-30

### [Vừa] Kiểm tra hostname không hỗ trợ địa chỉ IP (SAN iPAddress)

- **Vấn đề**: `HostnameVerifier` chỉ đọc SAN `dNSName` (tag 2), bỏ qua `iPAddress` (tag 7). Truy cập `https://<IP>/` với chứng chỉ hợp lệ cho IP luôn báo `RemoteCertificateNameMismatch`.
- **Vị trí**: `TqkLibrary.TlsClient/Native/Helpers/HostnameVerifier.cs:22-48`.
- **Vì sao**: sai hành vi so với `SslStream`; người dùng bị đẩy sang `InsecureSkipVerify` để né.
- **Ngày ghi**: 2026-11-30

### [Thấp] Giải nén dùng ReadAsStream đồng bộ

- **Vấn đề**: `ApplyDecompression` gọi `response.Content.ReadAsStream()` (bản đồng bộ) trong pipeline async.
- **Vị trí**: `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:91`.
- **Vì sao**: với content không phải stream có sẵn sẽ chặn thread; nên chuyển sang `ReadAsStreamAsync` trong `SendAsync`.
- **Ngày ghi**: 2026-11-30

### [Thấp] SemaphoreSlim theo host không bao giờ được dọn

- **Vấn đề**: `_connectGates` thêm một `SemaphoreSlim` cho mỗi host:port, không xoá và không dispose (kể cả trong `Dispose`).
- **Vị trí**: `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:37`, `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:152`, `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:277-286`.
- **Vì sao**: crawler gọi nhiều host thì dictionary phình mãi.
- **Ngày ghi**: 2026-11-30

### [Thấp] Thiếu test cho hủy request giữa chừng và retry

- **Vấn đề**: chưa có test cho đường hủy khi native đang đọc/ghi, cho việc không gửi lại POST, và cho kết nối h2 khi tắt reuse.
- **Vị trí**: `TqkLibrary.TlsClient.Tests/`.
- **Vì sao**: các lỗi ở trên đều nằm ở đường này.
- **Ngày ghi**: 2026-11-30
