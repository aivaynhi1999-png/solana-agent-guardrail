# Builder share draft (NOT POSTED)

Status: draft only. Do not post to X, Telegram or any builder group until Li explicitly approves.

## English

Solana Agent Guardrail update: 3 milestones from Superteam Vietnam feedback.

1. Isolated signer (Node built-in Ed25519, zero external deps): the agent never holds the private key. The signer re-checks the exact serialized bytes, hashes the exact message bytes (SHA-256) and signs only those bytes on ALLOW. A swapped or tampered transaction fails closed (DIGEST_MISMATCH).
2. False-positive benchmark: 27/27 distinct valid transactions allowed (0 false positives), 20/20 attack transactions blocked.
3. 5-minute quickstart: docs/QUICKSTART.md

Tests: npm test passes 119/119 Node tests + 27/27 legacy Python tests. Not audited; devnet first.

## Tiếng Việt

Cập nhật Solana Agent Guardrail: 3 mốc theo góp ý của Superteam Vietnam.

1. Bộ ký tách riêng (Ed25519 có sẵn trong Node, không phụ thuộc thư viện ngoài): agent không bao giờ giữ khóa bí mật. Bộ ký tự kiểm tra đúng các byte giao dịch đã tuần tự hóa, băm SHA-256 đúng phần message và chỉ ký đúng các byte đó khi kết quả là ALLOW. Giao dịch bị tráo hoặc sửa sau khi kiểm tra sẽ bị từ chối (DIGEST_MISMATCH).
2. Đo báo nhầm: 27/27 giao dịch hợp lệ khác nhau được cho phép (0 báo nhầm), 20/20 giao dịch tấn công bị chặn.
3. Hướng dẫn tự tích hợp trong 5 phút: docs/QUICKSTART.md

Kiểm thử: npm test đạt 119/119 bài Node + 27/27 bài Python cũ. Chưa kiểm toán độc lập; nên thử trên devnet trước.
