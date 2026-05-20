# Kịch bản 1 - Phá hoại Trang Web

Dưới đây là kịch bản số 1 từ trang Splunk:

Hôm nay là ngày đầu tiên của Alice tại Trung tâm Điều hành An ninh (SOC) của Wayne Enterprise. Lucius giao cho Alice nhiệm vụ đầu tiên: một công văn từ Sở Cảnh sát Thành phố Gotham (GCPD). GCPD đã tìm thấy bằng chứng trực tuyến (http://pastebin.com/Gw6dWjS9) rằng trang web www.imreallynotbatman.com được lưu trữ trên dải địa chỉ IP của Wayne Enterprise đã bị xâm phạm. Nhóm tấn công có nhiều mục tiêu... nhưng một điểm mấu chốt trong phương thức hoạt động của chúng là phá hoại trang web nhằm làm bẽ mặt nạn nhân. Lucius yêu cầu Alice xác định liệu www.imreallynotbatman.com (blog cá nhân của CEO Tập đoàn Wayne) có thực sự bị xâm phạm hay không.

---

## Câu hỏi

### Kịch bản 1: Tấn công Ứng dụng Web (APT Web Defacement)

* **Q101:** Địa chỉ IPv4 khả dĩ của một thành viên thuộc nhóm Po1s0n1vy đang rà quét `imreallynotabatman.com` để tìm lỗ hổng ứng dụng web là gì?

* **Q102:** Công ty nào đã tạo ra công cụ quét lỗ hổng web mà nhóm Po1s0n1vy đã sử dụng?

* **Q103:** Hệ quản trị nội dung (CMS) nào mà trang web `imreallynotabatman.com` có khả năng đang sử dụng?

* **Q104:** Tên của tệp tin đã làm thay đổi giao diện (deface) trang web `imreallynotabatman.com` là gì? *(Vui lòng chỉ cung cấp tên tệp kèm phần mở rộng).*

* **Q105:** Cuộc tấn công này đã sử dụng DNS động (Dynamic DNS) để phân giải đến địa chỉ IP độc hại. Tên miền đầy đủ (FQDN) liên quan đến cuộc tấn công này là gì?

* **Q106:** Địa chỉ IPv4 nào mà nhóm Po1s0n1vy đã gắn với các tên miền được chuẩn bị sẵn (pre-staged domains) để tấn công Wayne Enterprises?

* **Q108:** Địa chỉ IPv4 nào có khả năng đang thực hiện tấn công dò đoán mật khẩu (brute-force) vào trang web `imreallynotabatman.com`?

* **Q109:** Tên của tệp thực thi (executable file / backdoor) do Po1s0n1vy tải lên máy chủ là gì?

* **Q110:** Mã băm MD5 của tệp thực thi đã được tải lên đó là gì?

* **Q111:** Sở Cảnh sát Gotham (GCPD) báo cáo rằng TTP (Chiến thuật, Kỹ thuật và Quy trình) phổ biến của nhóm APT Po1s0n1vy là: Nếu xâm nhập ban đầu thất bại, chúng sẽ gửi email lừa đảo (spear-phishing) có đính kèm mã độc tùy chỉnh đến mục tiêu. Mã độc này thường kết nối trực tiếp với cơ sở hạ tầng tấn công ban đầu của Po1s0n1vy. Sử dụng kỹ thuật thu thập thông tin tình báo (OSINT), hãy cung cấp mã băm SHA256 của phần mềm độc hại này.

* **Q112:** Mã Hex đặc biệt (Magic byte / Hex signature) nào được liên kết với phần mềm độc hại tùy chỉnh được đề cập trong câu hỏi Q111?

* **Q114:** Mật khẩu đầu tiên được thử trong cuộc tấn công brute-force là gì?

* **Q115:** Một trong các mật khẩu được thử trong cuộc tấn công brute-force là tên bài hát yêu thích của James Brodsky (do ban nhạc Coldplay thể hiện). Chúng ta đang tìm một từ có sáu ký tự. Đó là từ nào?

* **Q116:** Mật khẩu chính xác để truy cập quyền quản trị (Admin) vào hệ thống quản lý nội dung của `imreallynotabatman.com` là gì?

* **Q117:** Độ dài mật khẩu trung bình được sử dụng trong cuộc tấn công brute-force là bao nhiêu? *(Làm tròn đến số nguyên gần nhất).*

* **Q119:** Có bao nhiêu mật khẩu duy nhất (unique passwords) đã được thử trong suốt cuộc tấn công brute-force?

---

## Bắt đầu Điều tra

### Q101: Địa chỉ IPv4 khả dĩ của một thành viên nhóm Po1s0n1vy đang quét imreallynotbatman.com để tìm lỗ hổng ứng dụng web là gì?

Đầu tiên, chúng ta cần xác định địa chỉ IP thuộc về máy chủ web của mình, rất có thể đó là máy chủ mà nhóm tấn công đang quét. Chúng ta có thể chạy truy vấn SPL bên dưới để trả về địa chỉ IP đích có số lần truy cập cao nhất, rất có thể đó là máy chủ web.

```
index="botsv1" sourcetype="stream:http" | top dest_ip
```
Kết quả trả về cho thấy địa chỉ IP đích phổ biến nhất là `192.168.250.70`. 

![s1](images/s1.png)

Chúng ta có thể kiểm tra lại và xác nhận rằng đây thực sự là địa chỉ IP thuộc về `imreallynotbatman.com` bằng cách thêm địa chỉ IP này vào câu truy vấn, và sau đó kiểm tra xem nó thường được liên kết với dữ liệu nào nhất trong trường `site`. Chúng ta sẽ thấy rằng nó chủ yếu được liên kết với `imreallynotbatman.com`.

![s2](images/s2.png)

Dựa vào thông tin này, bước tiếp theo chúng ta cần tìm xem src_ip nào có lượt truy cập cao nhất vào địa chỉ 192.168.250.70. Đây có thể là dấu hiệu của hành vi web scanning, qua đó giúp chúng ta xác định được kẻ tấn công. Bằng cách chạy câu truy vấn SPL dưới đây:

```
index ="botsv1" sourcetype="stream:http" dest_ip="192.168.250.70" | top src_ip
```
![s3](images/s3.png)


Kết quả sẽ cho thấy `40.80.148.42` là địa chỉ có số lượt truy cập đứng đầu (nhiều vượt trội so với các IP khác).

Với thông tin vừa có được, chúng ta có thể chạy câu truy vấn SPL dưới đây để tìm kiếm các dữ liệu giá trị trong kết quả trả về.

```
index ="botsv1" sourcetype="stream:http" dest_ip="192.168.250.70" src_ip="40.80.148.42"
```
![s4](images/s4.png)

Đáng chú ý, một số kết quả hiển thị trường src_headers có chứa chuỗi "Acunetix Web Vulnerability Scanner - Free Edition" — điều này khẳng định chắc chắn rằng địa chỉ IP 40.80.148.42 đang thực hiện dò quét lỗ hổng web và chính là kẻ tấn công.
![s5](images/s5.png)

**Vậy, câu trả lời cho Q101 là: `40.80.148.42`**

### Q102: Công ty nào đã tạo ra công cụ quét lỗ hổng web mà Po1s0n1vy sử dụng?

Như đã thấy ở trên, công cụ quét lỗ hổng web được sử dụng bởi Po1s0n1vy là "Acunetix Web Vulnerability Scanner - Free Edition". Acunetix là một công ty chuyên về bảo mật ứng dụng web, cung cấp các giải pháp để phát hiện và khắc phục lỗ hổng bảo mật trong các ứng dụng web.

**Vậy, câu trả lời cho Q102 là: `Acunetix`**

### Q103: Hệ thống quản lý nội dung (CMS) nào mà imreallynotbatman.com có khả năng đang sử dụng?

Khi phân tích một vụ tấn công web, việc đầu tiên là phải biết website đó chạy bằng mã nguồn gì (WordPress, Joomla, Drupal...), từ đó mới biết được hacker có thể khai thác những lỗ hổng (CVE) nào tương ứng.
Để xác định hệ thống quản lý nội dung (CMS) mà `imreallynotbatman.com` có khả năng đang sử dụng, chúng ta có thể tìm kiếm các dấu hiệu trong dữ liệu HTTP. Một cách để làm điều này là tìm kiếm các trường `src_headers` có chứa thông tin về CMS.

![s6](images/s6.png)
![s7](images/s7.png)

**Câu trả lời: Joomla**

### Q104: Tên của tệp tin đã làm phá hoại trang web imreallynotbatman.com là gì? Vui lòng chỉ gửi tên tệp kèm phần mở rộng.

Website bị đổi giao diện tức là hacker phải ép trang web hiển thị một file hình ảnh lạ mang tính chất chế giễu hoặc đe dọa.
Để tìm ra tên của tệp tin này chúng ta lọc tìm các yêu cầu tải thông tin (GET request) trên máy chủ web bằng lệnh sau:

``` 
index="botsv1" sourcetype="stream:http" src_ip="192.168.250.70" http_method=GET
```
![s8](images/s8.png)

Nhìn vào kết quả, chúng ta thấy rằng một số kết quả tìm kiếm chứa một request phương thức HTTP GET được sử dụng cho một tệp có tên poisonivy-is-coming-for-you-batman.jpeg. Đây có thể là tệp đã được sử dụng để phá hoại trang web.

**Vậy, câu trả lời cho Q104 là: `poisonivy-is-coming-for-you-batman.jpeg`**

### Q105: Cuộc tấn công này đã sử dụng DNS động để phân giải đến địa chỉ IP độc hại. Tên miền đầy đủ (FQDN) liên quan đến cuộc tấn công này là gì?

Đáp án cho câu hỏi này đã xuất hiện ở trên 

![s82](images/s8.png)

**Vậy, câu trả lời cho Q105 là: `prankglassinebracket.jumpingcrab.com`**

### Q106: Địa chỉ IPv4 nào mà Po1s0n1vy đã gắn với các tên miền được chuẩn bị sẵn để tấn công Wayne Enterprises?

Chúng ta có thể dựa vào bức ảnh trước đó, sử dụng câu truy vấn:

```
index="botsv1" "poisonivy-is-coming-for-you-batman.jpeg" sourcetype="stream:http"
```
Tìm đến dest_ip trong kết quả trả về, chúng ta sẽ thấy rằng địa chỉ IP được gắn với các tên miền được chuẩn bị sẵn để tấn công Wayne Enterprises là `23.22.63.114`.

![s9](images/s9.png)

**Vậy, câu trả lời cho Q106 là: `23.22.63.114`**

### Q108: Địa chỉ IPv4 nào có khả năng đang thực hiện tấn công dò đoán mật khẩu (brute-force) vào trang web imreallynotbatman.com?

Hành vi Brute-force Web thực chất là việc gửi hàng loạt yêu cầu đăng nhập (POST) trong một khoảng thời gian cực kỳ ngắn từ một địa chỉ IP. Để tìm ra kẻ này, chúng ta dùng hàm thống kê theo số lượng kết nối để chỉ ra IP có số lần gửi yêu cầu cao bất thường.

Tôi sẽ sử dụng câu truy vấn SPL dưới đây để xuất ra một bảng dữ liệu gồm: các giá trị trong trường form_data, trường uri (giúp cung cấp ngữ cảnh về trang web mà phương thức HTTP POST hướng tới, rất hữu ích cho các bước sau), và địa chỉ src_ip liên quan đến sự kiện đó."

```
index=botsv1 sourcetype=stream:http dest_ip="192.168.250.70" http_method=POST | stats count by src_ip, form_data, uri
```
![s10](images/s10.png)

Bảng của chúng ta cho thấy có một số kết quả liên quan đến địa chỉ IP nguồn `23.22.63.114`, dường như đang thực hiện nhiều lần đăng nhập với tên người dùng "admin" và nhiều mật khẩu khác nhau tại urigiá trị trường `/joomla/administrator/index.php`. Điều này cho chúng ta biết rằng kẻ tấn công đang thực hiện một cuộc tấn công vét cạn mật khẩu vào trang quản trị từ địa chỉ IP nguồn là `23.22.63.114`.

**Vậy đáp án cho Q108 là: `23.22.63.114`**

### Q109: Tên của tệp thực thi (executable file / backdoor) do Po1s0n1vy tải lên máy chủ là gì?

Vì là tệp thực thi nên nó sẽ có phần mở rộng là .exe. Chúng ta có thể tìm kiếm các tệp có phần mở rộng này trong dữ liệu HTTP bằng cách sử dụng câu truy vấn SPL dưới đây:

```
index=botsv1 http_method=POST "*.exe"
```
![s11](images/s11.png)

Kết quả trả về cho thấy có một tệp thực thi được tải lên với tên `3791.exe`.

**Vậy, câu trả lời cho Q109 là: `3791.exe`**

### Q110: Mã băm MD5 của tệp thực thi đã được tải lên đó là gì?

Vì đã biết tên tệp thực thi là `3791.exe`, chúng ta có thể tìm kiếm mã băm MD5 của tệp này bằng cách sử dụng câu truy vấn SPL dưới đây:

```
index=botsv1 "3791.exe"
```

![alt text](images/s12.png)

`ec78c938d8453739ca2a370b9c275971ec46caf6e479de2b2d04e97cc47fa45d`
Chuỗi này có độ dài 64 ký tự, cho thấy đây là một mã băm SHA256, không phải MD5. 

Chúng ta có thể thử tìm tệp thực thi độc hại này trong một sourcetype khác, chẳng hạn như xmlwineventlog:microsoft-windows-sysmon/operational (Windows Sysmon). Điều này hoàn toàn có cơ sở vì rất có thể tệp đã được mở hoặc khởi chạy thông qua giao diện dòng lệnh (command line), và thông thường hệ thống sẽ ghi lại mã băm (hash) của tất cả các tệp được thực thi. Hãy chạy thử câu truy vấn SPL dưới đây để xem chúng ta có phát hiện thêm dấu vết nào đáng chú ý không

![s13](images/s13.png)

Tôi nhận được 1 kết quả có MD5trường với giá trị là AAE3F5A29935E6ABCC2C2754D12A9AF0.

**Vậy, câu trả lời cho Q110 là: `AAE3F5A29935E6ABCC2C2754D12A9AF0`**

### Q111: Mã băm SHA256 của phần mềm độc hại tùy chỉnh được đề cập trong câu hỏi Q111 là gì?

Tìm kiếm trên VirusTotal với mã băm MD5 `AAE3F5A29935E6ABCC2C2754D12A9AF0` cho thấy rằng tệp này có mã băm SHA256 là `ec78c938d8453739ca2a370b9c275971ec46caf6e479de2b2d04e97cc47fa45d`.

**Vậy, câu trả lời cho Q111 là: `ec78c938d8453739ca2a370b9c275971ec46caf6e479de2b2d04e97cc47fa45d`**

### Q112: Mã Hex đặc biệt (Magic byte / Hex signature) nào được liên kết với phần mềm độc hại tùy chỉnh được đề cập trong câu hỏi Q111?

Splunk BOTSv1 cung cấp gợi ý rằng chúng ta cần thực hiện thêm nghiên cứu bên ngoài trên VirusTotal để xác định mã hex liên quan. Trong tab Cộng đồng, chúng ta thấy giá trị hex của53 74 65 76 65 20 42 72 61 6e 74 27 73 20 42 65 61 72 64 20 69 73 20 61 20 70 6f 77 65 72 66 75 6c 20 74 68 69 6e 67 2e 20 46 69 6e 64 20 74 68 69 73 20 6d 65 73 73 61 67 65 20 61 6e 64 20 61 73 6b 20 68 69 6d 20 74 6f 20 62 75 79 20 79 6f 75 20 61 20 62 65 65 72 21 21 21

![alt text](images/s14.png)

### Q114: Mật khẩu đầu tiên được thử trong cuộc tấn công brute-force là gì?

Để tìm ra mật khẩu khởi đầu của chiến dịch dò đoán, ta cần truy xuất các yêu cầu HTTP POST từ địa chỉ IP của kẻ tấn công (`23.22.63.114`) nhắm vào trang đăng nhập quản trị. Điểm mấu chốt là phải sắp xếp lại các bản ghi sự kiện theo trình tự thời gian thực (Chronological order - từ cũ nhất đến mới nhất) và trích xuất bản ghi xuất hiện đầu tiên.

```
index=botsv1 sourcetype=stream:http dest_ip="192.168.250.70" src_ip="23.22.63.114" http_method=POST uri=/joomla/Administrator/index.php
| sort 0 _time 
| head 1 
| table _time, form_data
```

![s15](images/s15.png)

Kết quả trả về cho thấy mật khẩu đầu tiên được thử là `12345678`.

**Vậy, câu trả lời cho Q114 là: `12345678`**

### Q115: Một trong các mật khẩu được thử trong cuộc tấn công brute-force là tên bài hát yêu thích của James Brodsky (do ban nhạc Coldplay thể hiện). Chúng ta đang tìm một từ có sáu ký tự. Đó là từ nào?

Để tìm ra mật khẩu đặc biệt này, ta cần bóc tách (extract) chuỗi mật khẩu nằm bên trong trường dữ liệu `form_data` của các gói tin Brute-force từ IP `23.22.63.114`. Sau đó, ta dùng hàm tính độ dài để lọc ra tất cả các mật khẩu có đúng 6 ký tự (`length = 6`) rồi thống kê lại để đối chiếu với tên các bài hát nổi tiếng của ban nhạc Coldplay.

Nhóm nhạc này có các bài hát có 6 ký tự là Aliens, Broken, Church, Clocks, Murder, Ocean, Shiver, Sparks, Wizkid, và Yellow.

```
index=botsv1 sourcetype=stream:http dest_ip="192.168.250.70" src_ip="23.22.63.114" http_method=POST uri=/joomla/Administrator/index.php
| rex field=form_data "(?i)passwd=(?<string>[a-zA-Z]{6})"
| search string IN (Aliens, Broken, Church, Clocks, Murder, Oceans, Shiver, Sparks, Wizkid, Yellow)
| table src_ip string
```

![alt text](images/s16.png)

**Đáp án: Yellow**


### Q116: Mật khẩu chính xác để truy cập quyền quản trị (Admin) vào hệ thống quản lý nội dung của `imreallynotabatman.com` là gì?

Tôi nhận định rằng trong cuộc tấn công brute force, mật khẩu đúng sẽ có tần suất xuất hiện trong log cao vượt trội so với các mật khẩu sai (thường chỉ xuất hiện một lần). Do đó, tôi sẽ dùng lệnh SPL dưới đây để thống kê các mật khẩu được thử theo tần suất. Tạm thời, tôi loại bỏ IP độc hại khỏi truy vấn để bao quát cả những lượt đăng nhập bằng mật khẩu đúng từ các người dùng hợp lệ khác."

```
index=botsv1 sourcetype=stream:http dest_ip="192.168.250.70" http_method=POST uri=/joomla/Administrator/index.php
| rex field=form_data "passwd=(?<string>\w+)"
| stats count by string
| sort - count
| table string, count
```
![alt text](images/s17.png)

Từ kết quả, ta thấy tất cả các chuỗi ngoại trừ một chuỗi đều có số lần xuất hiện là 1, trong khi chuỗi còn lại batmancó số lần xuất hiện là 2. Dựa trên kết quả này, batman là mật khẩu chính xác.

**Vậy, câu trả lời cho Q116 là: `batman`**


### Q117: Độ dài mật khẩu trung bình được sử dụng trong cuộc tấn công brute-force là bao nhiêu? (Làm tròn đến số nguyên gần nhất).

Sử dụng hàm eval và stats để xác định độ dài trung bình.

![alt text](images/s18.png)

Sử dụng truy vấn, ta thấy rằng độ dài chuỗi trung bình cho cuộc tấn công mật khẩu bằng phương pháp vét cạn, được làm tròn đến số nguyên gần nhất là 6.
**Vậy, câu trả lời cho Q117 là: `6`**

### Q119: Có bao nhiêu mật khẩu duy nhất (unique passwords) đã được thử trong suốt cuộc tấn công brute-force?

Để xác định quy mô của từ điển mà hacker đã sử dụng, ta cần đếm số lượng các mật khẩu không trùng lặp. Vẫn sử dụng tập dữ liệu các gói tin POST gửi từ IP tấn công `23.22.63.114` vào trang đăng nhập, ta tiếp tục dùng Biểu thức chính quy (Regex) để bóc tách mật khẩu. Tuy nhiên, ở bước thống kê cuối cùng, thay vì dùng lệnh `count` (đếm tất cả), ta phải dùng hàm `dc()` (Distinct Count) để Splunk chỉ đếm các giá trị duy nhất.

![s19](images/s19.png)

Kết quả cho thấy có 412 mật khẩu duy nhất đã được thử trong cuộc tấn công brute-force.

**Vậy, câu trả lời cho Q119 là: `412`**
