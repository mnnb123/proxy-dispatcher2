# Hướng dẫn API đổi IP theo port (Proxy phiên)

API này cho phép gọi một đường link để thay sock mới cho một port, không cần đăng nhập panel. Nó chỉ hoạt động với nhóm **Proxy phiên** (nhóm có bật "giữ lịch sử", ví dụ `shopsocks5`); port thuộc nhóm khác luôn bị từ chối.

Có bốn việc làm được:

| Việc | Đường dẫn |
|---|---|
| Thay sock mới cho port | `/api/pub/port/{port}/new` |
| Xem port đang dùng IP nào | `/api/pub/port/{port}` |
| Gắn lại sock cũ theo IP | `/api/pub/port/{port}/recall` |
| Gia hạn IP (phiên mới, IP cũ) | `/api/pub/port/{port}/renew` |

> **Lưu ý về chi phí:** mỗi lần gọi `new` thành công là mua một sock mới từ ShopSocks5, tức là trừ một lượt trong gói. Ai có key đều gọi được, nên chỉ đưa key cho người cần dùng.

## 1. Bật API

1. Mở panel, vào nhóm Proxy phiên (ví dụ `shopsocks5`).
2. Tìm mục **"API cho khách: tự đổi IP theo port"**.
3. Tick **"Bật API cho nhóm này"**.
4. Chọn mặc định cho sock mới: nước (mã 2 chữ, ví dụ `US`), bang, thành phố, loại IP, mức rủi ro.
5. Đặt **"Giãn cách đổi IP (giây)"**: khoảng thời gian tối thiểu giữa hai lần đổi trên cùng một port. Đặt `0` để không giới hạn.
6. Bấm **"Lưu cài đặt API"**.

Lưu xong có hiệu lực ngay, không cần khởi động lại dịch vụ.

Tùy chọn **"IP mới không trùng IP nhóm đã từng có"**: nếu bật, sock có IP mà nhóm đã từng dùng sẽ bị bỏ và lấy bù. Sock bị bỏ vẫn bị trừ lượt.

## 2. Lấy key

Có ba loại key, loại nào cũng dùng được trong link:

| Loại key | Dùng được cho | Lấy ở đâu |
|---|---|---|
| Key riêng của port | đúng một port | nhập số port vào ô **"Port của khách"**, bấm **"Copy link đổi IP mới"** |
| Key theo dải port | các port bạn liệt kê (ví dụ `40400-40404,40410`) | tạo trong cùng mục, kèm ghi chú |
| Key chung của nhóm | mọi port của nhóm | hiện trong cùng mục; chỉ nên dùng cho việc tự động hóa của chính bạn |

Nút **"Copy link của mọi port"** chép sẵn link cho toàn bộ port của nhóm.

Nút **"Đổi key (link cũ hết hiệu lực)"** tạo lại key chung. Mọi key riêng của port cũng đổi theo, nên các link đã phát trước đó sẽ ngừng hoạt động. Key theo dải port không bị ảnh hưởng; muốn thu hồi thì xóa từng key.

## 3. Cách gọi

Địa chỉ gốc là địa chỉ panel: `http://<IP_VPS>:<PORT_PANEL>` (cổng panel mặc định là `8000`).

Key truyền bằng một trong hai cách:

- tham số `?key=KEY` trên link, hoặc
- header `X-API-Key: KEY`.

Gọi bằng GET hay POST đều được, nên có thể dán thẳng link vào trình duyệt.

### 3.1. Thay sock mới

```
GET /api/pub/port/40430/new?key=KEY
```

Chọn vị trí, loại IP, mức rủi ro khác mặc định bằng cách thêm tham số:

| Tham số | Ý nghĩa | Ví dụ |
|---|---|---|
| `country` | mã nước 2 chữ | `country=US` |
| `state` | bang | `state=Texas` |
| `city` | thành phố | `city=Dallas` |
| `type` | loại IP: `residential`, `business`, `cellular`, `hosting` | `type=residential` |
| `level` | mức rủi ro: `low`, `medium`, `high`, `veryhigh` (hoặc số `1`-`4`) | `level=low` |

Truyền `country` thì bang và thành phố mặc định bị bỏ; truyền `state` thì thành phố mặc định bị bỏ. Tham số nào không truyền thì theo cài đặt trong panel.

Ví dụ:

```bash
curl "http://<IP_VPS>:8000/api/pub/port/40430/new?key=KEY&country=US&state=Texas"
curl "http://<IP_VPS>:8000/api/pub/port/40430/new?key=KEY&country=US&type=residential&level=low"
```

Kết quả khi thành công:

```json
{
  "success": true,
  "port": 40430,
  "proxy": "<IP_VPS>:40430",
  "ip": "203.0.113.25",
  "country": "US",
  "state": "Texas",
  "city": "Dallas",
  "isp": "Example ISP",
  "sock_type": "residential"
}
```

Lệnh này có thể mất tới khoảng 150 giây vì phải chờ ShopSocks5 trả sock; hãy đặt thời gian chờ phía gọi đủ dài. Địa chỉ proxy (`IP_VPS:port`) không đổi, chỉ IP ra ngoài đổi. Các kết nối đang mở qua sock cũ có thể bị ngắt, nên hãy đổi IP khi ứng dụng đang rảnh.

### 3.2. Xem port đang dùng gì

```
GET /api/pub/port/40430?key=KEY
```

```json
{
  "success": true,
  "port": 40430,
  "proxy": "<IP_VPS>:40430",
  "assigned": true,
  "ip": "203.0.113.25",
  "country": "US",
  "status": "alive"
}
```

`assigned` là `false` khi port chưa có sock; khi đó không có `ip`, `country`, `status`. Lệnh này không tốn lượt.

### 3.3. Gắn lại sock cũ theo IP

```
GET /api/pub/port/40430/recall?key=KEY&ip=203.0.113.25
```

Lệnh này tìm trong lịch sử của nhóm sock từng có IP đó, gắn lại vào port rồi kiểm tra xem nó còn sống không. Không tốn lượt. Nó không kéo dài thời gian sống của sock: nếu sock cũ đã hết phiên, hãy dùng `renew` (mục 3.4).

```json
{
  "success": true,
  "port": 40430,
  "proxy": "<IP_VPS>:40430",
  "ip": "203.0.113.25",
  "restored": true,
  "alive": true,
  "current_ip": "203.0.113.25",
  "same_ip": true
}
```

| Trường | Ý nghĩa |
|---|---|
| `restored` | `true` nếu vừa gắn lại; `false` nếu port vốn đang dùng IP này |
| `alive` | sock cũ còn phản hồi hay không |
| `current_ip` | IP ra ngoài thực tế lúc kiểm tra |
| `same_ip` | IP thực tế có đúng là IP bạn yêu cầu không |
| `note` | có khi sock cũ đã chết; lúc đó nên gọi `new` |

### 3.4. Gia hạn IP

```
GET /api/pub/port/40430/renew?key=KEY
GET /api/pub/port/40430/renew?key=KEY&ip=203.0.113.25
```

Lệnh này bấm nút **"Renew session"** trên trang ShopSocks5 (mục Socks5 24H) thay bạn: ShopSocks5 tìm một phiên còn sống trên đúng IP đó và trả về sock mới (địa chỉ, tài khoản, mật khẩu mới) nhưng IP ra ngoài giữ nguyên. Sock mới được gắn vào port; sock cũ được cất vào lịch sử nhóm.

- Không có `ip`: gia hạn IP mà port đang dùng.
- Có `ip`: gia hạn một IP nhóm đã từng dùng rồi gắn vào port này (kể cả port đang trống). IP đang nằm ở port khác thì bị từ chối.

```json
{
  "success": true,
  "port": 40430,
  "proxy": "<IP_VPS>:40430",
  "ip": "203.0.113.25",
  "requested_ip": "203.0.113.25",
  "same_ip": true,
  "country": "US",
  "state": "Texas",
  "city": "Dallas",
  "isp": "Example ISP"
}
```

Điều kiện và giới hạn:

- Phải nhập **tài khoản website** ShopSocks5 trong panel (tên đăng nhập, mật khẩu, khóa 2FA nếu có). Chỉ có token API thì lệnh này không chạy.
- Chỉ gia hạn được sock đã lấy trong **24 giờ qua** (ShopSocks5 chỉ liệt kê những sock đó).
- ShopSocks5 từ chối nếu IP thật không còn online. Khi đó port giữ nguyên sock cũ; hãy gọi `new`.
- Mỗi lần gọi chỉ bấm gia hạn đúng một lần, không tự thử lại.
- Áp dụng cùng "Giãn cách đổi IP" như `new`, nhưng tính riêng: vừa `renew` xong vẫn gọi `new` được.
- Việc gia hạn có trừ lượt trong gói hay không là do ShopSocks5 quyết định; hãy xem "Used today" trước và sau lần gọi đầu tiên.

## 4. Lỗi thường gặp

Mọi lỗi đều trả về dạng `{"success": false, "error": "..."}`.

| Mã HTTP | Thông báo | Nguyên nhân và cách xử lý |
|---|---|---|
| 403 | `invalid port or key` | Sai key, port không thuộc nhóm Proxy phiên, hoặc API chưa bật. Mọi trường hợp đều trả cùng một thông báo. |
| 429 | `too soon, wait before asking for a new IP` (hoặc `... before renewing again`) | Chưa hết thời gian giãn cách. Chờ số giây ghi trong `retry_after_sec` (cũng có trong header `Retry-After`). |
| 429 | `a change is already running for this port` | Port đang có một lệnh đổi khác chạy. Chờ lệnh đó xong rồi gọi lại. |
| 400 | `country must be a 2-letter code, e.g. US` | Mã nước sai định dạng. |
| 400 | `sock_type must be residential, business, cellular or hosting` | `type` sai. |
| 400 | `level must be 1-4` | `level` sai; dùng `low`, `medium`, `high`, `veryhigh` hoặc `1`-`4`. |
| 400 | `ip is required, e.g. ?ip=1.2.3.4` | Gọi `recall` mà thiếu hoặc sai `ip`. |
| 404 | `this IP was never used in this group` | `recall` hoặc `renew` với IP không có trong lịch sử nhóm. |
| 409 | `this IP is in use on another port` | `recall` hoặc `renew` với IP đang nằm ở port khác. |
| 400 | `the port has no IP to renew; pass ?ip=1.2.3.4` | `renew` trên port trống mà không truyền `ip`. |
| 404 | `this IP is not among the socks taken in the last 24 hours; ...` | `renew` với sock lấy quá 24 giờ. Gọi `new`. |
| 502 | `renew failed (the IP is probably offline): ...` | ShopSocks5 từ chối gia hạn, thường do IP thật đã offline. Gọi `new`. |
| 502 | `provider website unavailable: ...` | Không đăng nhập hoặc không đọc được trang ShopSocks5 (sai mật khẩu, trang đòi captcha, đang tạm dừng sau lỗi). |
| 502 | `renewed, but the provider did not return the new address` | Đã gia hạn nhưng không nhận được địa chỉ sock mới; xem trang Socks5 24H. |
| 503 | `the provider website account is not configured` | Chưa nhập tài khoản website ShopSocks5 trong panel. |
| 409 | `port changed while the request was running` | Cấu hình port đổi trong lúc đang lấy sock. Sock đã mua được cất vào lịch sử nhóm (mục `fetched`) để gắn tay. |
| 502 | `provider error: ...` | ShopSocks5 báo lỗi (hết lượt, không có sock, lỗi mạng). Thử lại sau hoặc đổi vị trí. |
| 502 | `no sock available for this filter` | Không có sock khớp bộ lọc. Đổi nước, bang hoặc thành phố. |
| 502 | `only IPs that were already used came back; ...` | Bật "không trùng IP" và mọi sock trả về đều đã dùng. Thử lại hoặc đổi vị trí. |
| 502 | `the exclude list is unavailable, try again later` | Không tải được danh sách IP loại trừ. Thử lại sau. |
| 503 | `provider is not configured` | Chưa nhập thông tin ShopSocks5 trong panel. |

## 5. Ví dụ tự động hóa

Đổi IP cho một port rồi in IP mới:

```bash
curl -s --max-time 180 \
  -H "X-API-Key: KEY" \
  "http://<IP_VPS>:8000/api/pub/port/40430/new" | jq -r '.ip // .error'
```

Đổi IP cho nhiều port bằng key chung của nhóm, mỗi port cách nhau 2 giây:

```bash
for p in 40430 40431 40433; do
  curl -s --max-time 180 "http://<IP_VPS>:8000/api/pub/port/$p/new?key=KEY_CHUNG" | jq -c '{port, ip, error}'
  sleep 2
done
```

## 6. Bảo mật

- Key nằm trên link nên sẽ lưu trong lịch sử trình duyệt và log của máy gọi. Khi tự động hóa, nên dùng header `X-API-Key`.
- Panel chạy HTTP thường thì key đi qua mạng không mã hóa. Nếu gọi từ ngoài mạng tin cậy, hãy đặt panel sau HTTPS.
- Đưa cho khách key riêng của port hoặc key theo dải port; không đưa key chung của nhóm.
- Nghi lộ key: xóa key theo dải port đó, hoặc bấm "Đổi key" để vô hiệu mọi key riêng của port.
- Đặt giãn cách đổi IP lớn hơn 0 để một key bị lộ không đốt hết lượt trong vài phút.
