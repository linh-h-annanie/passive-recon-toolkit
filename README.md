# Ứng dụng Python trong trinh sát bị động ở lĩnh vực an toàn thông tin

Đồ án học phần **SEC1302 - Python cho An toàn thông tin**, Học kỳ 1, năm học 2026-2027.
Học viện Công nghệ Bưu chính Viễn thông (PTIT).

---

## Thông tin dự án

* **Đề tài:** #01 - Ứng dụng Python trong trinh sát bị động ở lĩnh vực an toàn thông tin
* **Nhóm:** G1 
* **Giảng viên hướng dẫn:** ThS. Phan Nghĩa Hiệp (`hieppn@ptithcm.edu.vn`)

| Vai trò / MSSV | Họ tên | GitHub | Email |
|-|-|-|-|
| **Giảng viên** | ThS. Phan Nghĩa Hiệp | Giảng viên hướng dẫn | `hieppn@ptithcm.edu.vn` |
| **N25DCAT079** | Đặng Quang Huy | [@Kurookani](https://github.com/Kurookani) | `n25dcat079@student.ptithcm.edu.vn` |
| **N25DCAT086** | Hồ Thị Trúc Linh | [@linh-h-annanie](https://github.com/linh-h-annanie) | `n25dcat086@student.ptithcm.edu.vn` |
| **N25DCAT099** | Thân Lê Nhật Quang | [@nhatquangthl](https://github.com/nhatquangthl) | `n25dcat099@student.ptithcm.edu.vn` |
| **N25DCAT097** | Trần Thiên Hoàng Quân | [@lailawan](https://github.com/lailawan) | `n25dcat097@student.ptithcm.edu.vn` |
| **N25DCAT100** | Thái Mỹ Quyên | [@cybercyber123132](https://github.com/cybercyber123132) | `n25dcat100@student.ptithcm.edu.vn` |

---

## Tổng quan

**Passive Recon Toolkit** tự động hóa việc thu thập thông tin nguồn mở (OSINT) về tên miền và IP công khai bằng cách chỉ đọc dữ liệu mà bên thứ ba đã thu thập sẵn.

Nguyên tắc trinh sát bị động của nhóm:

1. **Không quét cổng:** không gửi gói tin TCP SYN/Connect tới máy chủ mục tiêu.
2. **Không thăm dò dịch vụ:** không gửi HTTP request hay payload tới ứng dụng của mục tiêu.
3. **Truy vấn qua trung gian:**
   * WHOIS (đăng ký tên miền) và DNS (máy chủ tên miền đệ quy)
   * Nhật ký Certificate Transparency qua crt.sh (RFC 6962)
   * Shodan và Censys (công cụ tìm kiếm thiết bị Internet)
   * IPinfo (vị trí địa lý, ASN) và APIVoid (danh tiếng IP)
   * Google Dorks qua Pagodo (tùy chọn, mặc định tắt)

> Shodan và Censys tự quét ở một phía. Dữ liệu nhận về là bản ghi lịch sử do bên thứ ba quan sát, không phải trạng thái hiện tại của mục tiêu.

---

## Quickstart (Windows CMD / PowerShell)

Yêu cầu: `git` và Python. Nhóm đã kiểm thử trên **Python 3.12**; các bản 3.10 trở lên chưa kiểm thử.

| Bước | Giai đoạn | Việc cần làm / Câu lệnh | |
|-|-|-|-|
| 1.0 | Tải mã nguồn | `git clone https://github.com/linh-h-annanie/passive-recon-toolkit.git`<br>`cd passive-recon-toolkit` | 
| 2.0 | Tạo và kích hoạt môi trường ảo | `python -m venv .venv`<br>`.venv\Scripts\activate`<br>Linux/macOS: `source .venv/bin/activate` | 
| 3.0 | Cài đặt thư viện | `pip install -r requirements.txt` | 
| 4.0 | Cấu hình API key (chỉ cần khi chạy live) | CMD: `copy .env.example .env`<br>PowerShell: `cp .env.example .env`<br>Mở `.env` và điền: `SHODAN_API_KEY`, `CENSYS_API_TOKEN`, `CENSYS_ORG_ID`, `IPINFO_TOKEN`, `APIVOID_API_KEY` | 
| 5.0 | Chạy Unit Test (offline) | `python -m unittest tests/test_shodan_censys.py tests/test_merge_all.py tests/test_whois_dns_crtsh.py`<br>Chạy thêm test Dorks: `python -m unittest tests.test_shodan_censys tests.test_merge_all tests.test_whois_dns_crtsh tests.test_dorks_mod` |
| 6.0 | Chạy Demo offline (an toàn) | `python run_demo.py offline --targets example.com example.org` | 
| 7.0 | Chạy Live (gọi API thật) | `python main.py example.com --mode live --i-allow-network --dorks demo`<br>Hoặc chạy live rồi xuất HTML: `python run_demo.py live --targets example.com --dorks demo` | 
| 8.0 | Xem báo cáo đầu ra | `explorer output\runs` | 

Xem tất cả tùy chọn của chương trình: `python main.py --help`.

---


## Cấu trúc mã nguồn Repository


```text
.
├── main.py
├── run_demo.py                   
├── requirements.txt            
├── .env.example                
├── .gitignore                  
├── README.md                   
│
├── core/
│   ├── config.py
│   └── merger.py               
│
├── modules/                    
│   ├── whois_mod.py            
│   ├── dns_mod.py              
│   ├── crtsh_mod.py            
│   ├── shodan_mod.py           
│   ├── censys_mod.py           
│   ├── ipinfo_mod.py           
│   ├── apivoid_mod.py         
│   ├── dorks_mod.py           
│   └── google_search_client.py 
│
├── vendor/
│   └── pagodo/                 
│       ├── pagodo.py          
│       ├── UPSTREAM.json       
│       └── LICENSE             
│
├── tests/
│   ├── test_ipinfo_apivoid.py                 
│   ├── test_whois_dns_crtsh.py 
│   ├── test_shodan_censys.py   
│   ├── test_ipinfo_goc.py      
│   ├── test_apivoid_goc.py     
│   ├── test_apivoid_ssl.py     
│   ├── test_dorks_mod.py      
│   ├── test_merge_all.py       
│   └── bangiaominhchunggsgd/   
│
└── output/
    ├── runs/                   
    ├── apivoid_sample_8.8.8.8.json
    ├── apivoid_ssl_sample_google.com.json
    ├── example.com_shodan_censys.json
    ├── example.net_shodan_censys.json
    ├── example.net.*
    └── example.com.*
                   
```

---

## Tài liệu tham khảo

1. N. Krishna, *Python for Cybersecurity Cookbook*, BPB Online, 2024, Chương 2 “Passive Reconnaissance”, tr. 19–85, và mã nguồn đi kèm (thư mục `Chapter 02`).
2. Google Search Central, “In-depth guide to how Google Search works”. <https://developers.google.com/search/docs/fundamentals/how-search-works>
3. Google Search Help, “Refine Google searches”. <https://support.google.com/websearch/answer/2466433?hl=en>
4. Exploit Database, “Google Hacking Database”. <https://www.exploit-db.com/google-hacking-database>
5. opsdisk, “pagodo”, README và thông báo ngừng bảo trì. <https://github.com/opsdisk/pagodo>
6. IETF, *RFC 3912: WHOIS Protocol Specification*.
7. IETF, *RFC 1034* và *RFC 1035: Domain Names – Concepts and Facilities; Implementation and Specification*.
8. IETF, *RFC 5280: Internet X.509 Public Key Infrastructure Certificate and CRL Profile*.
9. IETF, *RFC 6962: Certificate Transparency*.
10. IETF, *RFC 7505: A “Null MX” No Service Resource Record for Domains That Accept No Mail*.
11. Shodan, tài liệu lập trình REST API. <https://developer.shodan.io/api>
12. Censys, tài liệu Search API và Platform API. <https://docs.censys.com/reference>
13. IPinfo, trang dịch vụ và bảng giá. <https://ipinfo.io/pricing>
14. APIVoid, trang đăng ký và tài liệu API. <https://app.apivoid.com/register/>
15. crt.sh, Certificate Search. <https://crt.sh/>
---
