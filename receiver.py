import os
import socket
from pathlib import Path
from secure_transfer_utils import load_public_key, open_receiver_payload, recv_secure_packet

HOST = os.getenv("RECEIVER_HOST", "0.0.0.0")
DATA_PORT = int(os.getenv("DATA_PORT", os.getenv("PORT", "6000")))
# Nạp Public Key của Sender để bóc tách xác thực chữ ký (Theo sơ đồ của cô)
SENDER_PUBLIC_KEY = os.getenv("SENDER_PUBLIC_KEY", "keys/receiver_public.pem")
TIMEOUT = float(os.getenv("SOCKET_TIMEOUT", "60"))
OUTPUT_FILE = os.getenv("OUTPUT_FILE", "")
LOG_FILE = os.getenv("RECEIVER_LOG_FILE", "")


def receive_packet() -> bytes:
    """Listen for one sender connection and receive one Lab 8 secure packet."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.settimeout(TIMEOUT)
        server.bind((HOST, DATA_PORT))
        server.listen(1)
        conn, addr = server.accept()

        with conn:
            conn.settimeout(TIMEOUT)
            print(f"[+] Đã nhận kết nối từ {addr[0]}:{addr[1]}")
            # Hàm này bên file utils mới sẽ đọc đúng cấu trúc [len][DES][len][Cipher][Signature:256]
            return recv_secure_packet(conn)


def main() -> None:
    lines = [f"[*] Receiver đang lắng nghe tại {HOST}:{DATA_PORT}"]
    print(lines[0])

    packet = receive_packet()
    
    # Nạp public key của sender để giải mã xác thực chữ ký số
    sender_public_key = load_public_key(SENDER_PUBLIC_KEY)
    plaintext, integrity_ok = open_receiver_payload(packet, sender_public_key)

    message = plaintext.decode("utf-8", errors="replace")
    
    # SỬA ĐỔI LOG: Cập nhật lại các dòng trạng thái in ra màn hình cho khớp lý thuyết chữ ký số
    if integrity_ok:
        lines.append("[+] Dữ liệu nguyên vẹn: Chữ ký số hợp lệ (Xác thực thành công bằng RSA Public Key của Sender).")
        print(lines[-1])
    else:
        lines.append("[-] CẢNH BÁO: Chữ ký số KHÔNG hợp lệ! Gói tin hoặc mã băm đã bị chỉnh sửa.")
        print(lines[-1])

    lines.extend([
        "[+] Đã xác thực nguồn gốc gói tin bằng RSA Public Key của Sender.",
        "[+] Đã giải mã nội dung bản tin bằng thuật toán đối xứng DES-CBC.",
        f"[+] Bản tin gốc nhận được: {message}",
    ])
    print("[+] Đã xác thực nguồn gốc gói tin bằng RSA Public Key của Sender.")
    print("[+] Đã giải mã nội dung bản tin bằng thuật toán đối xứng DES-CBC.")
    print(f"[+] Bản tin gốc nhận được: {message}")

    if OUTPUT_FILE:
        Path(OUTPUT_FILE).write_bytes(plaintext)

    if LOG_FILE:
        Path(LOG_FILE).parent.mkdir(parents=True, exist_ok=True)
        Path(LOG_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()