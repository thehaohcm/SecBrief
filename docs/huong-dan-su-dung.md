# Hướng dẫn sử dụng VulnLoop

VulnLoop là công cụ **triage CVE + pentest có kiểm soát** cho từng server/container:
chọn target → tìm CVE (hoặc để AI tự tìm) → AI hỏi/đáp bằng lệnh **read-only** → ra báo cáo verdict + cách vá;
tuỳ chọn bật **Live attack** để AI **thực sự chạy lệnh** (exploit, leo thang, loot) trên target.

> Mọi câu lệnh do AI đề xuất đều đi qua **guardrail** (blocklist) trước khi chạy. Guardrail không phải sandbox:
> Live mode **có thay đổi target và không rollback**.

---

## 1. Cài đặt & chạy

Yêu cầu: Docker + Docker Compose v2.

```bash
cp .env.example .env      # điền các biến bắt buộc (bảng bên dưới)
docker compose up -d --build
```

- UI: http://localhost:3000
- API: http://localhost:8000 (chỉ bind `127.0.0.1`, **không có auth** — đừng expose ra ngoài)
- Kiểm tra nhanh: `curl http://localhost:8000/api/health`

Lần đầu sẽ build image backend (có sẵn `trivy` và `docker` CLI). Lần scan Trivy đầu tiên tải Trivy DB (vài phút).

### Các biến `.env`

| Biến | Bắt buộc | Ý nghĩa |
|---|---|---|
| `AI_BASE_URL` | ✔ | Endpoint OpenAI-compatible (mặc định trong `.env.example`) |
| `AI_API_KEY` | ✔ | API key của model |
| `AI_MODEL_ID` | ✔ | Model dùng cho triage (và cho live nếu không đặt `LIVE_AI_MODEL_ID`) |
| `APP_SECRET_KEY` | ✔ nếu dùng SSH | Chuỗi bất kỳ; dùng để mã hoá SSH secret (Fernet, khoá dẫn xuất SHA‑256). `openssl rand -hex 32`. **Mất/đổi khoá ⇒ phải nhập lại secret SSH.** |
| `NEXT_PUBLIC_API_URL` | | URL backend mà **browser** gọi (mặc định `http://localhost:8000`) |
| `ENABLE_LOCAL_DOCKER_EXEC` | | `true` + bỏ comment dòng `/var/run/docker.sock` trong `docker-compose.yml` ⇒ cho phép `docker exec` vào container trên **host này** (nút Run / Live). Cẩn thận: docker.sock ≈ quyền root trên host. |
| `ENABLE_LIVE_EXEC` | | `true` ⇒ bật **Live attack** (AI thật sự chạy lệnh trên target). **Chỉ dùng model uncensored.** |
| `LIVE_AI_MODEL_ID` | | Model riêng cho Live (thường là model uncensored). Bỏ trống = dùng `AI_MODEL_ID`. |
| `LIVE_MAX_ROUNDS` | | Số round Live trước khi ép ra báo cáo (mặc định **10**). |
| `LIVE_CMD_TIMEOUT` | | Timeout mỗi lệnh Live, giây (mặc định **90**). AI có thể xin ngắn hơn qua `timeout_s` nhưng không vượt quá giá trị này. |
| `MAX_TURNS` | | Số round triage trước khi ép ra báo cáo cuối (mặc định **5**). |
| `NVD_API_KEY` | | Không bắt buộc nhưng rất nên có: rate limit NVD tăng 10× (0.7 s/req thay vì 6.5 s/req). |
| `CORS_ORIGINS` | | Mặc định `http://localhost:3000,http://127.0.0.1:3000`. |
| `TRIVY_DB_REPOSITORY` / `TRIVY_JAVA_DB_REPOSITORY` | | Dùng mirror nếu `ghcr.io` bị chặn. |

Sau khi sửa `.env`: `docker compose up -d` (đổi biến không cần build lại trừ khi đổi `NEXT_PUBLIC_API_URL` — biến này được nhúng lúc build frontend).

---

## 2. Chuẩn bị target: trang **Servers**

Mỗi target là một **Server** với 3 kiểu kết nối (`connection_type`):

| Kiểu | Khi nào dùng | Cần gì |
|---|---|---|
| `manual` | Máy không truy cập được từ VulnLoop | Không. Bạn tự chạy lệnh AI đề xuất và **paste output / upload screenshot** lại. Nút Run và Live **không dùng được**. |
| `local_docker` | Container đang chạy trên **chính host của VulnLoop** | `container_name` + `ENABLE_LOCAL_DOCKER_EXEC=true` + mount `docker.sock` |
| `ssh` | Server/VM Linux (hoặc Windows có OpenSSH) | `ssh_host`, `ssh_user`, `ssh_port`, `ssh_auth_type` = `password` hoặc `private_key` (key **không có passphrase**) + secret |

Các trường khác: `name` (duy nhất), `os` (vd `Ubuntu 22.04` / `Windows Server 2022` — có ảnh hưởng tới lệnh Live trên Windows), `environment` (`prod|staging|dev|lab`), `tags`, `notes` (ghi chú tự do, được đưa vào prompt).

Với `ssh`: bấm **Test connection** (icon) một lần để **pin host key** (TOFU). Lần đầu sẽ hiện fingerprint để bạn đối chiếu; nếu sau này key đổi, Run/Live sẽ từ chối cho tới khi bạn **Reset host key**.

---

## 3. Tìm CVE: trang **Find CVEs**

Hai tab:

1. **Find CVEs (NVD)** — nhập `CVE-2024-xxxx` hoặc `app version` (vd `nginx 1.25.5`), bấm **Search NVD**.
   - Kết quả được **lọc theo version ngay trên server** (dùng version ranges trong NVD), cột *Why it matches* nói lý do.
   - NVD bị rate limit (429) → thông báo kèm thời gian chờ; kết quả được cache RAM 1 giờ.
   - ⚠️ Không chọn `NVD_API_KEY` thì mỗi request cách nhau ~6.5 s; tìm theo product+version chỉ lấy tối đa 400 ứng viên đầu (cảnh báo *truncated* nếu NVD còn nhiều hơn) — khi đó nên có version cụ thể hoặc dùng Trivy.
2. **Trivy Scan** — chọn server đích rồi scan:
   - **Docker image** (vd `nginx:1.25`), hoặc
   - **SBOM / lockfile** (CycloneDX/SPDX JSON, `package-lock.json`, `requirements.txt`, `go.sum`, `pom.xml`, …; ≤ 50 MB).
   - Kết quả là **findings** (pkg / installed / fixed / severity / target) gắn với server đó; scan lại cùng target sẽ thay thế findings cũ.
   - Lưu ý: scan cho biết *artifact chứa gì*, không chứng minh server đang chạy nó.

Tick tối đa **10 CVE** từ bảng kết quả, chọn **Target server**, rồi **Start Assessment**.
CVE lấy từ NVD được **tự lưu** vào DB khi bắt đầu assessment (không còn bước "save" riêng).

### Không muốn chọn CVE? → **Auto pentest**

Bấm **Auto pentest** (cạnh *Start Assessment*, hoặc icon ⌖ trên từng dòng ở trang **Servers**):
- Không cần tick CVE nào. Assessment được tạo với `auto=true`, `cve_ids=[]`.
- AI chạy chế độ **DISCOVER** (vẫn read-only như triage): map target (OS, service, version, port, docker.sock, k8s token…) và ghi facts với key cố định, quan trọng nhất là **`pkg.<product>.version`** (vd `pkg.nginx.version = 1.25.5`).
- Khi discovery xong, backend **tự tra NVD** cho các `pkg.*` đó (`discover.py`, tối đa 5 sản phẩm → tối đa 10 CVE, ưu tiên KEV + CVSS cao) và điền vào `cve_ids` của assessment.
- Nếu bật Live: **mỗi round Live cũng làm việc này** — facts AI báo trong round được khớp NVD ngay, round sau prompt đã có CVE + link PoC.

---

## 4. Triage (Assessment có CVE)

Mỗi **Assessment** = 1 server + 1–10 CVE (hoặc `auto`). Trang assessment có 2 cột: trái là CVE/findings + **Server facts**, phải là timeline các bước và form trả lời.

Luồng 1 round triage:

1. AI (model `AI_MODEL_ID`) trả JSON: `status`, `reasoning`, **1 lệnh read-only** (`next_command`), và các fact trích được (`extracted_facts`).
2. Backend kiểm lệnh bằng guardrail policy `readonly`. Lệnh bị chặn ⇒ AI được sửa **1 lần**; vẫn sai thì bước đó không có lệnh (`command_blocked`).
3. Bạn chạy lệnh:
   - `local_docker` / `ssh`: bấm **Run** → app chạy lệnh trong container/server, output đổ vào ô trả lời (30 s, cắt 32 KB). Bạn **xem/sửa (che secret)** rồi **Submit**.
   - `manual`: tự chạy trên máy và **paste output** (hoặc upload **screenshot**: png/jpg/gif/webp ≤ 8 MB; chỉ ảnh mới nhất được gửi lại, ảnh cũ sống dưới dạng facts).
4. Lặp tối đa `MAX_TURNS` round. Có thể bấm **Force Report** bất cứ lúc nào (hoặc tự Submit sau khi hết round) để AI chốt báo cáo.
5. **Final report**: `verdict` (Vulnerable / Not Vulnerable / Inconclusive — tổng thể = trường hợp xấu nhất), `per_cve[]`, `risk_summary`, `remediation_steps`, và **References & PoC links** (NVD/MITRE + link NVD, có đánh dấu *Exploit/PoC* — chỉ là link tham khảo, app không tải/chạy).

Ghi chú:
- **Facts** (`ServerFact`) là dữ liệu bền theo server: AI ghi key dạng `os.release`, `pkg.openssl.version`, `svc.nginx.listening`…; round sau và assessment sau đều đọc lại.
- Lệnh triage **không được** đọc file nhạy cảm (`/etc/shadow`, `.env`, key, `env`…), không ghi/redirect/chaining/sudo.
- Kết thúc: hết round hoặc AI thấy đủ thì assessment chuyển `reported`; muốn chạy lại thì tạo assessment mới.

---

## 5. Live attack (AI thật sự chạy lệnh)

Điều kiện: `ENABLE_LIVE_EXEC=true`, server `ssh` hoặc `local_docker`, và nên đặt `LIVE_AI_MODEL_ID` = **model uncensored** (model bị "censored" hay từ chối viết payload → sẽ lỗi 502).

Cách dùng: mở một assessment (có CVE hoặc **Auto pentest**), ở thẻ **Live attack** bấm **Attack for real** → xác nhận cảnh báo "State WILL change, no rollback".

Mỗi round:

1. AI trả JSON: 1 lệnh (`next_command`, có thể kèm `timeout_s`), `observations` (bằng chứng), `facts` (version/service quan sát được), `loot`.
2. Backend: guardrail policy `live` → **chạy thật** trên target (như bấm Run) → lưu output (đã lọc ANSI) → lưu `loot` thành fact `live.loot.<key>` và `facts` vào `ServerFact`.
3. Nếu assessment `auto`: khớp `pkg.*` facts với NVD ngay (`discover.py`) → CVE mới hiện ở "CVEs in scope" và xuất hiện ở prompt round sau kèm link PoC.
4. AI nhận lại output thật (tối đa **6000 ký tự đầu** mỗi output; output gốc cắt ở 32 KB) → quyết định bước kế.
5. Kết thúc khi AI trả `status=done` + `live_report`, hoặc hết `LIVE_MAX_ROUNDS`, hoặc bạn bấm **Finish now**.

Nút trên thẻ Live:
- **Attack for real** / **Attack again**: bắt đầu (hoặc reset rồi bắt đầu lại nếu đã xong).
- **Stop**: dừng **sau round hiện tại** (state giữ nguyên, có thể bấm Attack for real để chạy tiếp).
- **Finish now**: ép AI viết `live_report` ngay (không chạy thêm lệnh).
- **Reset**: xoá các round + report Live (triage/CVE/facts giữ nguyên).

Báo cáo Live (`live_report`): `risk`, `summary`, **`per_cve[]`** = `{cve_id, status: exploited|not_exploitable|not_reached, note}` cho mọi CVE trong scope, `exploited[]` (kỹ thuật/lệnh/bằng chứng/impact), **`extra_findings[]`** = lỗ hổng **không thuộc CVE** (weak creds, docker.sock, k8s token, SUID, cron ghi được…), `foothold`, `privilege`, `loot[]`, `next_steps[]`.

Cơ chế đáng biết trong Live:
- Lệnh chạy bằng shell **mới mỗi round** (`sh -c`, không TTY, stdin đóng) ⇒ không giữ `cd`/biến/background; dùng đường dẫn tuyệt đối + file `/tmp`. **Không có listener** ⇒ đừng trông chờ reverse shell; bằng chứng phải ra stdout.
- Trên Linux: lệnh được bọc `timeout <N> sh -c '<lệnh>'` **ngay trên target** (hết giờ là con cháu cũng chết), local chờ thêm 5 s. Windows target: không bọc (dùng syntax cmd/PowerShell).
- Lệnh **trùng** lệnh đã chạy ở round trước bị từ chối (AI được sửa 1 lần, temperature 0) — đỡ mất round.
- Lệnh bị guardrail chặn: AI sửa 1 lần; vẫn sai ⇒ bỏ lệnh, không chạy gì.
- Lỗi kết nối/timeout khi chạy: ghi vào output `[exec error] ...` để AI tính tiếp.
- Server `manual`: Live báo lỗi 400 (cần ssh/local_docker).

---

## 6. Guardrail & an toàn

`backend/app/guardrail.py` – 2 policy:

**`readonly` (triage)** – cấm gần như mọi thay đổi: `rm`, `cp/mv/tee/touch/mkdir/tar x`, `>` redirect, `;`/`&&`/`&`/`||`, `$(...)`/backtick, `sudo`, `kill`, `systemctl start/stop/restart`, package install, `sed -i`, `curl -o/-X/-d`, `wget` ghi file, `nmap/sqlmap/msfconsole/...`, `python -c`, file nhạy cảm … (cho phép `docker exec <container> <lệnh>` với lệnh trong vẫn theo bộ luật này).

**`live`** – cho gần hết: chaining, redirect, `sudo`, interpreter, scanner, payload, ghi `/tmp`, cài package, `systemctl restart`, `iptables -A`… **Chỉ chặn phá hoại không hồi được**: `rm` thư mục hệ thống (`/`, `/etc`, `/usr`, `/var`, `/home`, `/root`, `/data`…), `mkfs/fdisk/dd of=/dev/...`, `reboot/shutdown/poweroff`, fork bomb, `kill 1/-1`, `iptables -F/-X/-P`, `ufw disable`, `docker rm/rmi/prune`, `compose down -v`, `kubectl delete ns/pod…`, `helm uninstall/upgrade`, `apt remove/purge…`, `chmod 777 /`, `passwd` (cần TTY), `userdel root`, **`kill/pkill sshd`**, `systemctl restart ssh`.

Lưu ý: blocklist chỉ là lớp bảo vệ; **không rollback** — target sẽ thay đổi thật sau Live.

---

## 7. Export & dữ liệu

- Trang assessment: **Export / Download** → **Markdown (.md)**, **JSON (.json)** (kèm `Content-Disposition: attachment`), hoặc **Print / Save as PDF**.
- Bản export gồm: metadata, server, CVE (kèm descriptions), findings Trivy, final report, **Live attack** (rounds + report + `per_cve` + `extra_findings`), References, Server facts, timeline triage.
- Dữ liệu: SQLite `data/vulnloop.db`, ảnh upload `data/uploads/`. Backup cả `data/` **và** `APP_SECRET_KEY`.

---

## 8. API nhanh (nếu muốn tự động hoá)

Base: `http://localhost:8000/api`. Các endpoint "động tới target" yêu cầu header `X-VulnLoop: 1` (chống CSRF).

| Method & path | Việc |
|---|---|
| `GET /health` | `ai_configured`, `trivy_version`, `docker_exec_enabled`, `crypto_configured`, `live_exec_enabled` |
| `GET/POST /servers`, `GET/PUT/DELETE /servers/{id}` | Quản lý server (secret SSH chỉ ghi, không bao giờ trả ra) |
| `POST /servers/{id}/test-connection` *(+X‑VulnLoop)* | Test kết nối + pin host key |
| `DELETE /servers/{id}/ssh-host-key` *(+X‑VulnLoop)* | Reset host key đã pin |
| `GET /servers/{id}/findings?q=&severity=` | Findings Trivy của server |
| `GET /servers/{id}/facts` | Facts đã thu thập (triage + live) |
| `GET /cves?q=&severity=&kev=&limit=&offset=` | CVE đã lưu trong DB |
| `GET /cves/lookup?q=<CVE-id hoặc 'app version'>` | Tra NVD (read-only, cache 1h) |
| `GET /cves/{cve_id}` | Chi tiết 1 CVE |
| `POST /scan/trivy` (multipart: `server_id`, `image` **hoặc** `file`) | Scan Trivy, lưu findings |
| `POST /assessments` `{server_id, cve_ids?: [], auto?: bool}` | Tạo assessment + chạy turn triage đầu tiên (`cve_ids` rỗng ⇒ **auto**) |
| `GET /assessments`, `GET /assessments/{id}`, `DELETE /assessments/{id}` | Danh sách / chi tiết / xoá |
| `POST /assessments/{id}/steps` (multipart: `text` / `image`) | Gửi output round hiện tại → AI chạy turn kế |
| `POST /assessments/{id}/steps/{step_id}/run` *(+X‑VulnLoop)* | Chạy lệnh của bước mới nhất (ssh/local_docker) |
| `POST /assessments/{id}/force-report` | Ép AI viết final report ngay |
| `GET /assessments/{id}/export?format=md\|json` | Tải báo cáo |
| `GET /assessments/{id}/live` | Trạng thái Live (rounds, `cve_ids`, report) |
| `POST /assessments/{id}/live/step` *(+X‑VulnLoop)* `{force?: bool}` | Chạy **1 round Live** (cần `ENABLE_LIVE_EXEC=true`) |
| `DELETE /assessments/{id}/live` *(+X‑VulnLoop)* | Reset Live run |

Ví dụ tối thiểu (auto pentest qua API):

```bash
curl -s -X POST localhost:8000/api/assessments -d '{"server_id":1,"cve_ids":[],"auto":true}'
# -> {"id": 7, "auto": true, ...}; gửi output của từng round triage:
curl -s -X POST localhost:8000/api/assessments/7/steps -F "text=$(uname -a)"
# Live: mỗi lần gọi chạy 1 round (cần header X-VulnLoop: 1):
curl -s -X POST -H 'X-VulnLoop: 1' -H 'Content-Type: application/json' localhost:8000/api/assessments/7/live/step -d '{}'
```

---

## 9. Xử lý sự cố

| Triệu chứng | Nguyên nhân / cách xử lý |
|---|---|
| `403 Live mode is disabled` | Chưa bật `ENABLE_LIVE_EXEC=true` trong `.env` rồi `docker compose up -d`. |
| `403 Missing X-VulnLoop header` | Gọi API thiếu header `X-VulnLoop: 1`. |
| `400 This server is in manual mode` | Run/Live chỉ chạy với `ssh`/`local_docker`; sửa server hoặc tự chạy lệnh. |
| `400 Local Docker exec is disabled` | Bật `ENABLE_LOCAL_DOCKER_EXEC=true` **và** bỏ comment `/var/run/docker.sock` trong `docker-compose.yml`, rồi `up -d --build`. |
| `Container has no sh (distroless?)` | Dùng `manual` cho server đó. |
| `SSH host key CHANGED since it was pinned` | MITM hoặc cài lại server. Kiểm tra rồi bấm **Reset host key** → Test connection lại. |
| `SSH host key not pinned yet` | Bấm **Test connection** một lần. |
| `SSH authentication failed` | Sai user/password/key; key có passphrase chưa hỗ trợ (dùng key không passphrase). |
| `AI_BASE_URL/AI_API_KEY/AI_MODEL_ID not set` / `AI request failed` / `502` | Kiểm tra `.env` + kết nối tới gateway model; model censored có thể từ chối → đổi model hoặc `LIVE_AI_MODEL_ID`. |
| `AI did not follow the required format` (502) | Model không trả JSON hợp lệ sau 2 lần; thử lại hoặc đổi model / giảm temperature. |
| `429 NVD rate limit ...` | Chờ theo `Retry-After` (hoặc đặt `NVD_API_KEY`). |
| `504 NVD did not answer within 20s` | NVD chậm; thử lại. |
| Trivy scan chậm / lỗi tải DB | Lần đầu tải DB; nếu `ghcr.io` bị chặn đặt `TRIVY_DB_REPOSITORY`. |
| `Unknown CVE(s): ... Search NVD or scan the server first.` | CVE chọn không có trong DB và không có trong cache lookup (quá 1h hoặc chưa lookup) → lookup lại rồi Start. |
| Live bị `[exec error] Command timed out` | Tăng `LIVE_CMD_TIMEOUT`, hoặc dùng `timeout_s` thấp hơn / lệnh gọn hơn (`head`, `-m 20`). |
| Auto không tìm được CVE | AI chưa ghi facts dạng `pkg.<product>.version` (xem Server facts), hoặc NVD không có dữ liệu version cho sản phẩm; bổ sung facts/scan Trivy rồi tạo assessment mới. |
| Triage verdict `Inconclusive` | Bằng chứng chưa đủ (package có thể chưa được cài/chạy). Thêm round hoặc scan Trivy để có finding. |
| Mất SSH secret sau khi đổi `APP_SECRET_KEY` | Nhập lại secret cho server đó. |

---

## 10. Giới hạn đã biết & mẹo

- **Không auth**: app chỉ bind `127.0.0.1`; đừng đưa ra Internet khi chưa có proxy/auth. Docker.sock (nếu bật) ≈ quyền root trên host.
- **1 CVE/round triage, 1 lệnh/round Live** (hiện chưa có batch nhiều lệnh trong 1 round). `LIVE_MAX_ROUNDS` mặc định 10, tối đa 10 CVE trong scope; auto-discovery chỉ lấy tối đa 5 sản phẩm (5 request NVD).
- **Không có session bền / listener**: mỗi lệnh Live là shell mới; không reverse shell, không `msfconsole` tương tác.
- **Không upload payload**: chỉ chạy được lệnh ≤ 2000 ký tự (policy live), payload phải inline hoặc `curl` từ target.
- **SSH key có passphrase** chưa hỗ trợ. File nhạy cảm chỉ bị cấm trong triage (readonly); Live được đọc thoải mái (và đó là loot).
- **Model censored**: triage vẫn chạy được; Live nên dùng model uncensored (`LIVE_AI_MODEL_ID`) vì model "hiền" hay từ chối viết payload.
- **NVD rate limit**: không có `NVD_API_KEY` thì mỗi lookup ~6.5 s; search theo product+version chỉ xét tối đa 400 ứng viên đầu (theo mặc định 2 trang).
- **Trivy**: cần `ghcr.io` (hoặc mirror); scan là "artifact có gì", không phải "server đang chạy gì".
- **Không rollback**: Live thay đổi thật. Trước khi bấm **Attack for real** trên prod, chắc chắn bạn có snapshot/rollback riêng.
- Mẹo: đặt `os`/`notes`/`tags` cho server thật rõ (vd `os=Ubuntu 22.04`, `notes=nginx 1.25 + PHP-FPM, docker container web1`) để prompt chính xác hơn; đặt `NVD_API_KEY`; giữ `data/` + `APP_SECRET_KEY` khi backup.

## 11. Chạy test backend (không cần pytest, không cần mạng)

```bash
cd backend
python tests/check_guardrail.py      # không cần dependency
for t in tests/check_*.py; do python "$t" || break; done
```
(Tests dùng mock AI/executor/NVD; `check_live.py` bọc toàn bộ luồng Live + auto-discovery.)




