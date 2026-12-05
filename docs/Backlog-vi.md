# Backlog

Việc còn treo và đề xuất của thư viện. Mỗi mục: vấn đề, vị trí, vì sao nên làm, ngày ghi. Xử lý xong thì xoá mục trong cùng commit.

### [Thấp] SemaphoreSlim theo host không bao giờ được dọn

- **Vấn đề**: `_connectGates` thêm một `SemaphoreSlim` cho mỗi host:port, không xoá và không dispose (kể cả trong `Dispose`).
- **Vị trí**: `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:37`, `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:152`, `TqkLibrary.TlsClient/TlsImpersonateHandler.cs:277-286`.
- **Vì sao**: crawler gọi nhiều host thì dictionary phình mãi.
- **Ngày ghi**: 2026-11-30

### [Thấp] Kiểm hostname vẫn dùng CN khi chứng chỉ không có SAN dNSName

- **Vấn đề**: `HostnameVerifier.Matches` vẫn so CN khi không có SAN `dNSName` (RFC 6125/CA-B Forum đã bỏ; `SslStream` trên .NET mới cũng không dùng CN khi có SAN). Phần wildcard `*.com` đã siết (2026-12-06); `*.co.uk` vẫn khớp vì cần Public Suffix List.
- **Vị trí**: `TqkLibrary.TlsClient/Native/Helpers/HostnameVerifier.cs` (đoạn CN fallback trong `Matches`).
- **Vì sao**: bỏ CN fallback có thể làm hỏng kết nối tới thiết bị nội bộ dùng chứng chỉ cũ chỉ có CN, nên cần user quyết.
- **Ngày ghi**: 2026-11-30

### [Thấp] Pool HTTP/1.1 không có idle timeout

- **Vấn đề**: kết nối nằm trong `TlsConnectionPool` không có hạn idle, nên pool giữ cả socket mà server đã đóng; lỗi chỉ lộ ở request kế tiếp (rồi được replay). Việc `Return` sau `Dispose` đã sửa (2026-12-06).
- **Vị trí**: `TqkLibrary.TlsClient/Pooling/TlsConnectionPool.cs`.
- **Vì sao**: giữ socket chết vô ích; cần chọn thời hạn (vd như `SocketsHttpHandler.PooledConnectionIdleTimeout`) và có thể là API công khai mới, nên cần user quyết.
- **Ngày ghi**: 2026-11-30

### [Thấp] Frame HTTP/2 có padding sai không bị báo lỗi

- **Vấn đề**: `ExtractData`/`ExtractHeaderBlockFragment` khi `Pad Length` >= độ dài payload (hoặc cờ PRIORITY với payload < 5 byte) lặng lẽ trả mảng rỗng thay vì coi là PROTOCOL_ERROR (RFC 9113 6.1, 6.2).
- **Vị trí**: `TqkLibrary.TlsClient/Http2/Http2Connection.cs` (`ExtractData`, `ExtractHeaderBlockFragment`).
- **Vì sao**: dữ liệu body/header bị mất im lặng thay vì lỗi rõ; nên ném `IOException` để Fault kết nối.
- **Ngày ghi**: 2026-12-06

### [Thấp] Thiếu test cho hủy request giữa chừng và retry

- **Vấn đề**: chưa có test cho đường hủy khi native đang đọc/ghi và cho kết nối h2 khi tắt reuse (việc không gửi lại POST đã có `HandlerRetryTests`).
- **Vị trí**: `TqkLibrary.TlsClient.Tests/`.
- **Vì sao**: các lỗi ở trên đều nằm ở đường này.
- **Ngày ghi**: 2026-11-30
