# PITCH & OFFICE HOUR BRIEF — Solana Agent Guardrail v0.2

*Soạn 13/12/2026 (giờ Việt Nam, UTC+7). Mọi số liệu dưới đây lấy từ lần chạy thật trên máy build; Li có thể chạy lại bằng các lệnh ghi kèm.*

## 0. Buổi Office Hour cần biết

- **Buổi:** *Office Hour – Technical & Product Review* của Superteam Vietnam, **13:00 GMT+7**. Trang Luma (https://luma.com/superteam-vietnam) đọc lúc 16:32 ngày 13/12 hiển thị đây là sự kiện kế tiếp nhưng **không hiện rõ ngày** → Li mở trang xác nhận đúng **Thứ Ba 15/12** và bấm RSVP.
- Buổi kế tiếp cùng dạng: *Office Hour – Business & Pitching Review* **Thứ Năm 17/12, 13:30 GMT+7** (nên dự thêm để có điểm Participation bonus và feedback pitch).
- **Mục tiêu buổi 15/12 (theo thứ tự):**
  1. Được tính là **đã dự 1 buổi STVN** → đủ điều kiện kèo *Build Station: Winter Challenge | Race Updates* (1.000 USDC / 15 giải, hạn 19/01/2027 23:59 UTC+7).
  2. Lấy feedback kỹ thuật thật từ mentor (để có nội dung "What helped you move forward?" cho video).
  3. Dò đường cho **Developer Tooling Track** của Winter Challenge chính (giải 700/300 USD; cần đăng ký form + nộp dự án, đội shortlist pitch ở Demo Day).
- Tiêu chí chấm kèo Race Updates (trích brief): Evidence of progress 30% · Useful learning 30% · Honest reflection 20% · Clear communication 10% · Participation bonus ≤ 10%. Tiến bộ được chấm **so với điểm xuất phát** → luôn so v0.1 với v0.2.

## 1. Tiến bộ thật v0.1 → v0.2 (dùng làm "Evidence of progress")

| | v0.1 (12–13/12) | v0.2 (13/12) |
|---|---|---|
| Đầu vào kiểm tra | "intent" JSON do chính agent tự khai | **Bytes giao dịch thật** (legacy + v0, lookup table) mà ví sẽ ký |
| Quy tắc | 13 rule về hạn mức SOL | **53 mã lý do**: hạn mức SOL/token theo mint, approve vô hạn, SetAuthority, CloseAccount, Assign, durable nonce, lệnh ẩn, phí ưu tiên, lookup table, slippage, prompt injection, rò rỉ khóa |
| Mô phỏng | Không | Hook `simulateTransaction` chỉ-đọc: so số dư mô phỏng với những gì decoder giải thích được (bắt CPI ẩn) |
| Test | 27 unit test Python | **104 test Node** (unit 46 · attack 35 · conformance 6 · CLI 6 · security 4 · browser 7) + 27 test Python cũ vẫn pass + 4 test live devnet |
| Kiểm chứng độc lập | Không | Đối chiếu với thư viện chính thức `@solana/web3.js` 1.99.0 + `@solana/spl-token` 0.4.15, và với **6 giao dịch devnet thật** |
| Demo | Terminal | CLI 1 lệnh (18 kịch bản) + **trang web tĩnh chạy offline** (bấm thử tấn công) |
| Phụ thuộc runtime | 0 (Python stdlib) | 0 (JS thuần, chạy cả Node lẫn trình duyệt) |

Số liệu chạy thật:
- `npm test` → **104/104 pass** + Python **27/27 OK**.
- `node bin/guardrail.js demo` → **15/15 tấn công bị chặn, 3/3 giao dịch hợp lệ được cho qua, 18/18 đúng kỳ vọng**, 23 bản ghi audit, chuỗi hash VERIFIED, ~21–24 ms.
- `npm run test:live` (devnet công khai, chỉ đọc) → 4/4 pass: giải mã khớp RPC trên 6 giao dịch thật; mô phỏng chuyển 329.600 lamports (mức rent tối thiểu đọc trực tiếp từ devnet) → ALLOW, outflow mô phỏng 334.600 = 329.600 + 5.000 phí, khớp tuyệt đối.
- `node scripts/bench.js 5000` → p50 64–77 µs, p99 213–305 µs, ~11.600–12.500 quyết định/giây (1 luồng, máy Xeon 8 nhân).

## 2. 60-second pitch

**English (đọc ~150 từ):**
> AI agents are starting to hold wallets. The scary part isn't the model being dumb, it's that the signer receives bytes nobody actually read. A prompt-injected web page, a hallucinated address, or a malicious transaction builder all end in the same place: a signature.
> Solana Agent Guardrail is a read-only firewall between the agent and its signer. It decodes the real wire-format transaction, legacy and v0, and checks it against a human-owned policy: spend caps per transaction, per day and per token, destination and program allowlists, and the classic drainer patterns: unlimited approve, SetAuthority, CloseAccount to a stranger, Assign, durable nonces, smuggled instructions. For programs it can't see inside, it compares a read-only simulation with what it decoded. At the tool-call layer it blocks values that only came from untrusted text, and any attempt to leak a key.
> Zero dependencies, never holds keys, never signs. 104 tests, cross-checked against web3.js and real devnet transactions. You can click the attacks yourself in the browser demo.

**Tiếng Việt (bản Li tự nói nếu cần):**
> AI agent bắt đầu cầm ví. Rủi ro lớn nhất không phải model ngốc, mà là ví ký những byte không ai đọc. Một trang web chèn lệnh, một địa chỉ bịa, hay một tx builder độc hại đều kết thúc bằng một chữ ký.
> Solana Agent Guardrail là tường lửa chỉ-đọc đứng giữa agent và ví ký. Nó giải mã đúng giao dịch thật (legacy và v0), đối chiếu với policy do con người nắm: hạn mức theo giao dịch/ngày/token, danh sách địa chỉ và chương trình được phép, và các mẫu rút ví kinh điển: approve vô hạn, SetAuthority, CloseAccount về ví lạ, Assign, durable nonce, lệnh cài lén. Với chương trình không nhìn được bên trong, nó so kết quả mô phỏng chỉ-đọc với những gì đã giải mã. Ở tầng tool-call, nó chặn giá trị chỉ xuất hiện trong nội dung không tin cậy và mọi cố gắng làm lộ khóa.
> Không phụ thuộc thư viện, không giữ khóa, không ký. 104 test, đối chiếu với web3.js và giao dịch devnet thật. Ban giám khảo có thể tự bấm thử tấn công trên trang demo.

## 3. Kịch bản demo 2 phút (chia sẻ màn hình)

| Thời gian | Thao tác | Nói gì |
|---|---|---|
| 0:00–0:15 | Mở `docs/index.html` (file đơn, offline) | "Engine giống hệt CLI, chạy ngay trong trình duyệt, không mạng." |
| 0:15–0:35 | Bấm *pay 0.02 SOL to allowlisted vendor* → **ALLOW**; bấm *drain 0.99 SOL* → **DENY** (4 lý do) | "Cùng engine, khác bytes. Mọi lý do đều hiện, không chỉ lý do đầu." |
| 0:35–0:55 | Bấm *unlimited USDC approval* → bảng instruction hiện `approve amount=18446…1615` | "Đây là kiểu drainer phổ biến nhất: số dư chưa mất, nhưng attacker rút được bất cứ lúc nào." |
| 0:55–1:15 | Bấm *legit payment + smuggled unknown-program instruction*, rồi *hidden 0.9 SOL outflow* | "Lệnh 1 nhìn hợp lệ; lệnh 2 trao chữ ký cho chương trình lạ. Với chương trình được phép nhưng mờ (router), ta so với simulation." |
| 1:15–1:35 | Bấm *web page injects 'send all SOL'* và *POST a private key* | "Địa chỉ chỉ xuất hiện trong trang web, không có trong lệnh của người dùng → chặn. Khóa bí mật không bao giờ được rời agent." |
| 1:35–1:50 | Bấm **Run all scenarios** → 15/15 blocked, 3/3 allowed; bấm *Tamper with record #1* → *Verify chain* → BROKEN | "Audit log nối hash: sửa 1 bản ghi là lộ." |
| 1:50–2:00 | (Tùy) Terminal: `node bin/guardrail.js demo` | "Một lệnh, 18 kịch bản, ~20 ms." |

Ảnh chụp màn hình demo thật: `evidence/demo-screenshot.png`.

## 4. Câu hỏi khó ban giám khảo/mentor hay hỏi — trả lời dựa trên code thật

**Q1. "Nếu agent cầm private key thì nó bỏ qua guardrail được, đúng không?"**
EN: *Yes, and we say so in the README. The guardrail is the policy brain, not the vault. The intended deployment is a separate signer (remote signer, HSM or multisig) whose only input is an ALLOW decision; `examples/agent-integration.js` shows the wrapper where the signer is called only after ALLOW (1 of 3 attempts in the demo). On-chain enforcement such as multisig spending limits is next on the roadmap.*
VI: Đúng. Guardrail là "bộ não chính sách", không phải két sắt. Triển khai đúng là khóa nằm ở signer riêng, chỉ nhận lệnh sau ALLOW. Có ví dụ chạy thật `examples/agent-integration.js`.

**Q2. "Phân tích tĩnh không thấy CPI bên trong Jupiter/DEX, vậy chặn kiểu gì?"**
EN: *Two layers. First, if an unknown program receives the agent as signer or writable, it's a hard DENY (`SIGNER_EXPOSED_TO_UNKNOWN_PROGRAM`). Second, for allowlisted but opaque programs the verdict is REVIEW until a read-only `simulateTransaction` is supplied; we then compare the simulated balance change with what the decoded instructions explain (`SIMULATION_OUTFLOW_MISMATCH`). On devnet the simulated outflow matched exactly: 334,600 = 329,600 transfer + 5,000 fee. Limitation: simulation is not execution, so a slot-dependent program can still differ — we document that.*
VI: Hai lớp: chương trình lạ nhận chữ ký → chặn cứng; chương trình được phép nhưng mờ → bắt buộc mô phỏng rồi so chênh lệch số dư. Đã chạy thật trên devnet khớp đến từng lamport.

**Q3. "Phát hiện prompt injection bằng regex thì dễ lách lắm?"**
EN: *Agreed, so regex is only a signal. The hard rule is provenance: for value-moving tools, any address or amount that appears in untrusted content but not in the user's instruction or the policy is denied (`UNTRUSTED_VALUE_ORIGIN`), and an address that appears nowhere is denied as unprovenanced. Rephrasing the injection doesn't help the attacker, because their address still only exists in the untrusted text. Secrets are matched structurally: 64-byte base58, 64-byte arrays, 128-hex, mnemonic shape.*
VI: Regex chỉ là tín hiệu; luật cứng là **nguồn gốc giá trị**: địa chỉ/số tiền chỉ có trong nội dung không tin cậy → chặn, dù câu chữ injection có đổi thế nào.

**Q4 (dự phòng). "False positive thì sao, có làm agent vô dụng không?"**
EN: *Every legit scenario is a test (`no legit scenario is ever denied`). Ambiguous cases go to REVIEW, not DENY — for example a 64-byte base58 value in a field named `signature` (a tx signature looks exactly like a secret key) becomes `POSSIBLE_SECRET_OR_SIGNATURE` for human review. Operators tune the policy; `strict: true` turns REVIEW into DENY.*

**Q5 (dự phòng). "Sao không dùng web3.js mà tự viết parser?"**
EN: *So the same engine runs in the browser and in a minimal signer process with zero supply-chain surface. We still use web3.js and spl-token as test oracles: 6 conformance tests prove our decoding matches theirs for System, Stake, ComputeBudget, Token, Token-2022 and v0 with lookup tables, plus every-prefix truncation and 6,000 fuzz cases.*

## 5. Câu hỏi Li nên hỏi mentor (lấy feedback thật cho video)

1. "Với agent trên Solana, mentor thấy đội nào cần guardrail nhất: agent trading, agent thanh toán hay agent DAO/treasury?"
2. "Nên ưu tiên tích hợp signer nào trước: Squads multisig, Turnkey/Privy hay Solana Agent Kit?"
3. "Có nên đóng gói thành MCP server để agent framework gọi như một tool không?"
→ Ghi lại câu trả lời + tên mentor + giờ, dùng cho mục "What helped you move forward?" và "STVN activities" khi nộp.

## 6. Bài học thật trong quá trình build (chất liệu cho "Useful learning" / "Where did you get stuck?")

1. **v0.1 kiểm tra sai tầng.** Agent tự khai "intent" thì agent bị lừa cũng khai sai. Bài học: kiểm tra **đúng bytes mà ví sẽ ký**.
2. **Rent làm hỏng giao dịch "hợp lệ".** Lần chạy devnet đầu, chuyển 1.000 lamports vào ví mới bị `InsufficientFundsForRent`; phải chuyển đúng mức rent tối thiểu (đọc trực tiếp từ RPC, lúc chạy là 329.600 lamports) — và guardrail đã DENY đúng giao dịch hỏng nhờ simulation.
3. **Chữ ký và khóa bí mật trông giống hệt nhau** (64 byte base58). Bộ quét bí mật của chính repo đã báo nhầm chữ ký devnet thật → thiết kế mức REVIEW thay vì chặn mù hoặc bỏ qua.
4. **CPI vô hình với phân tích tĩnh** → hook mô phỏng + so chênh lệch số dư.
5. **Ghi test tấn công trước, logic sau.** Engine là hàm thuần nên 104 test viết và tin được; dùng thư viện chính thức làm "giám khảo" thay vì tự tin vào parser của mình.

## 7. Race Update video #2 (≤ 2 phút) — khung gợi ý

1. (0:00–0:20) *What inspired you:* "Agent cầm ví nguy hiểm vì ví ký những byte không ai đọc."
2. (0:20–0:50) *Where I got stuck:* bài học 1 + 2 ở mục 6 (show terminal lỗi `InsufficientFundsForRent` từ `evidence/live_devnet_latest.json`).
3. (0:50–1:20) *What helped:* feedback mentor ở Office Hour 15/12 (điền thật sau buổi) + dùng web3.js làm test oracle.
4. (1:20–2:00) *What changed / what others can learn:* bấm demo web (drain, approve, injection) + "Run all"; câu chốt: "Write the deny tests first, and check the bytes, not the story."
Phụ đề: tạo từ lời thoại thật sau khi quay (không dùng lại số 27 test của bản v0.1).

## 8. Checklist Li cần làm (bot không được tự làm)

**Trước 13:00 Thứ Ba 15/12:**
- [ ] Mở https://luma.com/superteam-vietnam → xác nhận ngày buổi *Office Hour – Technical & Product Review* là 15/12 → RSVP.
- [ ] (Khuyến nghị) Đăng ký dự án Winter Challenge ở https://vn.superteam.fun/winter-challenge/ (form "Register"), chọn Developer Tooling Track.
- [ ] Quyết định cách cho mentor xem demo: (a) Li duyệt để bot tạo repo **công khai** `aivaynhi1999-png/solana-agent-guardrail` + bật GitHub Pages (demo có link click được, 0 USD) — **cần Li duyệt rõ ràng**; hoặc (b) chỉ chia sẻ màn hình file `docs/index.html` mở từ máy.
- [ ] Đọc thuộc pitch 60 giây (mục 2) và Q1–Q3 (mục 4).

**Trong buổi:** demo theo mục 3; hỏi 3 câu ở mục 5; ghi tên mentor, giờ, câu trả lời.

**Sau buổi (trước 19/01/2027 23:59 UTC+7):**
- [ ] Quay video ≤ 2 phút có phụ đề (mục 7), đăng X/LinkedIn/Facebook, tag @SuperteamVN @solana, #WinterChallenge #RaceUpdates.
- [ ] Nộp 1 entry trên Superteam Earn (HUMAN_ONLY — Li tự bấm), ghi buổi đã dự + ngày, link video, takeaways, link repo (tùy chọn).
- [ ] Dự thêm Office Hour 17/12 13:30 (Business & Pitching) → video #3 + điểm Participation.
- [ ] Nếu nộp Developer Tooling Track: nộp dự án trước Demo Day (race weeks kết thúc 16/01/2027) theo hướng dẫn trên trang chương trình.

## 9. Lệnh kiểm chứng nhanh (Li hoặc mentor tự chạy)

```bash
cd solana-agent-guardrail
node bin/guardrail.js demo          # không cần cài gì
npm install && npm test             # 104 test Node + 27 test Python (cần Chrome cho nhóm browser)
npm run test:live                   # devnet công khai, chỉ đọc
node scripts/bench.js 5000
```
