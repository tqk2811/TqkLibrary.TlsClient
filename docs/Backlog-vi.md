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

### [Cao] Response 1xx (103 Early Hints) bị coi là response cuối

- **Vấn đề**: HTTP/2 `FinishHeaderBlock` lấy khối HEADERS đầu tiên làm response (`TrySetResult`), khối HEADERS thật sau đó (status 200...) bị bỏ qua, nên người gọi nhận status 103 với header sai mà body của response thật. HTTP/1.1 cũng vậy: `ReadResponseAsync` đọc một status line duy nhất; với 1xx thì đặt Content-Length = 0 rồi trả về, phần response thật còn lại trên socket và bị đem làm "seed" cho request kế tiếp trên kết nối keep-alive (lệch response giữa các request).
- **Vị trí**: `TqkLibrary.TlsClient/Http2/Http2Connection.cs:348-357`, `TqkLibrary.TlsClient/Http1/Http1Connection.cs:91-125`.
- **Vì sao**: Cloudflare và nhiều CDN gửi 103 Early Hints cho client giống trình duyệt, nên đây là đường chạy thường. Sửa: gặp `:status`/status line 1xx (trừ 101) thì bỏ qua và chờ khối header tiếp theo.
- **Ngày ghi**: 2026-11-30

### [Cao] Response của request HEAD bị đọc body theo Content-Length nên treo

- **Vấn đề**: HTTP/1.1 chỉ coi 204/304/1xx là không có body; response của `HEAD` có `Content-Length: N` (đúng chuẩn) thì `Http1ContentStream` chờ đọc N byte không bao giờ tới, `ReadAsStringAsync`/`LoadIntoBufferAsync` treo tới khi server đóng; nếu server gửi tiếp dữ liệu thì body lại nuốt nhầm byte của response sau.
- **Vị trí**: `TqkLibrary.TlsClient/Http1/Http1Connection.cs:124-126`.
- **Vì sao**: RFC 9110 §9.3.2: response HEAD không có body. Sửa: thêm `request.Method == HttpMethod.Head` vào điều kiện `noBodyStatus`.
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

### [Vừa] Hủy một request HTTP/2 giữa lúc ghi frame giết cả kết nối dùng chung

- **Vấn đề**: `SendReservedAsync` truyền token của request vào `_stream.WriteAsync`/`FlushAsync` (HEADERS) và `WriteFrameLockedAsync` (DATA). Với `ImpersonatedTlsStream`, hủy token gọi `AbortTransport` (dispose transport), nên mọi stream khác đang multiplex trên cùng kết nối đều lỗi; nếu không dispose thì frame ghi dở lại làm lệch framing.
- **Vị trí**: `TqkLibrary.TlsClient/Http2/Http2Connection.cs:153-154`, `TqkLibrary.TlsClient/Http2/Http2Connection.cs:222-223`, `TqkLibrary.TlsClient/Native/ImpersonatedTlsStream.cs:211-221`.
- **Vì sao**: timeout của một request làm hỏng các request song song. Sửa: ghi frame bằng `_lifetime.Token`, token request chỉ dùng khi chờ lock/window rồi gửi RST_STREAM.
- **Ngày ghi**: 2026-11-30

### [Vừa] Không giới hạn kích thước khối header (CONTINUATION flood, HPACK) và dòng header HTTP/1.1

- **Vấn đề**: `_hdrBuf` gom CONTINUATION không giới hạn; `HpackDecoder.SetMaxDynamicSize` nhận mọi giá trị server gửi (RFC 7541 §6.3 bắt buộc không vượt SETTINGS_HEADER_TABLE_SIZE), `DecodeInteger` không chặn tràn số (shift > 28 cho giá trị âm). HTTP/1.1 `ReadLineAsync` gom một dòng/khối header vô hạn.
- **Vị trí**: `TqkLibrary.TlsClient/Http2/Http2Connection.cs:337-346`, `TqkLibrary.TlsClient/Http2/Hpack/HpackDecoder.cs:61-77`, `TqkLibrary.TlsClient/Http2/Hpack/HpackDecoder.cs:109-113`, `TqkLibrary.TlsClient/Http1/Http1Connection.cs:170-188`.
- **Vì sao**: server độc/proxy MITM làm client hết bộ nhớ (CVE-2024 CONTINUATION flood). Sửa: giới hạn tổng header (vd 256KB, như `MaxResponseHeadersLength`), kiểm size update <= giá trị đã quảng bá, chặn tràn integer.
- **Ngày ghi**: 2026-11-30

### [Vừa] Body HTTP/1.1 đọc đồng bộ trong Task.Run, không hủy được

- **Vấn đề**: `Http1ContentStream.ReadAsync` bọc `Read` đồng bộ trong `Task.Run(..., ct)`; token chỉ có tác dụng trước khi task chạy, còn `_inner.Read` (TLS native) chặn thread pool tới khi có dữ liệu. Hủy/timeout khi đang đọc body không có tác dụng và chiếm một thread mỗi lượt đọc.
- **Vị trí**: `TqkLibrary.TlsClient/Http1/Http1ContentStream.cs:157-169`.
- **Vì sao**: server chậm làm `HttpClient.Timeout` không cắt được việc đọc body. Sửa: cài `ReadAsync` thật gọi `_inner.ReadAsync(ct)` (đã có `CancellableOp`).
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

### [Thấp] SETTINGS của server không được kiểm hợp lệ

- **Vấn đề**: `ApplyServerSettings` nhận `MAX_FRAME_SIZE` bất kỳ (0 làm `SendBodyAsync` lặp chờ mãi vì chunk luôn 0) và `INITIAL_WINDOW_SIZE` > 2^31-1 ép `(int)` ra số âm; RFC 9113 §6.5.2 yêu cầu báo PROTOCOL/FLOW_CONTROL_ERROR.
- **Vị trí**: `TqkLibrary.TlsClient/Http2/Http2Connection.cs:286-311`.
- **Vì sao**: treo request có body thay vì báo lỗi rõ. Sửa: kiểm khoảng 16384..16777215 và <= 2^31-1, ngoài khoảng thì Fault.
- **Ngày ghi**: 2026-11-30

### [Thấp] EOF giữa khối header HTTP/1.1 bị coi là hết header

- **Vấn đề**: `ReadLineAsync` trả chuỗi rỗng khi EOF, vòng đọc header hiểu là dòng trống kết thúc header, nên response bị cắt cụt vẫn được trả về như hợp lệ.
- **Vị trí**: `TqkLibrary.TlsClient/Http1/Http1Connection.cs:104-105`, `TqkLibrary.TlsClient/Http1/Http1Connection.cs:178`.
- **Vì sao**: nên ném `IOException` khi EOF trước dòng trống.
- **Ngày ghi**: 2026-11-30

### [Thấp] Wildcard chứng chỉ và CN fallback lỏng hơn chuẩn

- **Vấn đề**: `MatchesPattern` chấp nhận `*.com`/`*.co.uk` (không yêu cầu ít nhất 2 nhãn sau wildcard) và vẫn dùng CN khi không có SAN (RFC 6125/CA-B Forum đã bỏ, `SslStream` trên .NET mới cũng không dùng khi có SAN).
- **Vị trí**: `TqkLibrary.TlsClient/Native/Helpers/HostnameVerifier.cs:13-20`, `TqkLibrary.TlsClient/Native/Helpers/HostnameVerifier.cs:58-72`.
- **Vì sao**: chỉ gây hại khi CA đã cấp sai, nhưng nên siết: từ chối wildcard khi phần sau `*.` có ít hơn 2 nhãn.
- **Ngày ghi**: 2026-11-30

### [Thấp] Kết nối HTTP/1.1 trả về pool sau khi handler đã Dispose bị rò

- **Vấn đề**: body đọc xong sau `TlsImpersonateHandler.Dispose` vẫn gọi `_pool.Return`, kết nối nằm lại trong pool đã dọn, không ai đóng. Pool cũng không có idle timeout nên giữ socket server đã đóng.
- **Vị trí**: `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:199-203`, `TqkLibrary.TlsClient/Pooling/TlsConnectionPool.cs:20-37`.
- **Vì sao**: rò socket; sửa bằng cờ `_disposed` trong pool (Return sau Dispose thì dispose luôn).
- **Ngày ghi**: 2026-11-30

### [Thấp] Thiếu test cho hủy request giữa chừng và retry

- **Vấn đề**: chưa có test cho đường hủy khi native đang đọc/ghi, cho việc không gửi lại POST, và cho kết nối h2 khi tắt reuse.
- **Vị trí**: `TqkLibrary.TlsClient.Tests/`.
- **Vì sao**: các lỗi ở trên đều nằm ở đường này.
- **Ngày ghi**: 2026-11-30
