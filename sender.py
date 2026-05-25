import os
import socket
from pathlib import Path
# ĐỒNG BỘ: Giữ nguyên hàm đã import
from secure_transfer_utils import build_sender_payload, load_private_key, parse_secure_packet

SERVER_IP = os.getenv("SERVER_IP", "127.0.0.1")
DATA_PORT = int(os.getenv("DATA_PORT", os.getenv("PORT", "6000")))
# Sử dụng Private Key của chính Sender để ký bản băm theo sơ đồ của cô
SENDER_PRIVATE_KEY = os.getenv("SENDER_PRIVATE_KEY", "keys/receiver_private.pem") 
MESSAGE_ENV = os.getenv("MESSAGE")
INPUT_FILE = os.getenv("INPUT_FILE", "")
LOG_FILE = os.getenv("SENDER_LOG_FILE", "")
TIMEOUT = float(os.getenv("SOCKET_TIMEOUT", "10"))


def get_plaintext() -> bytes:
    """Read plaintext from INPUT_FILE, MESSAGE, or keyboard input."""
    if INPUT_FILE:
        return Path(INPUT_FILE).read_bytes()
    if MESSAGE_ENV is not None:
        return MESSAGE_ENV.encode("utf-8")
    return input("Nhập bản tin: ").encode("utf-8")


def send_packet(host: str, port: int, packet: bytes) -> None:
    """Open one TCP connection and send all bytes."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect((host, port))
        sock.sendall(packet)


def main() -> None:
    plaintext = get_plaintext()
    
    # Nạp private key của sender để chuẩn bị ký số
    sender_private_key = load_private_key(SENDER_PRIVATE_KEY)
    
    # Truyền khóa private vào hàm build (thư viện mới sẽ dùng nó để ký bản băm + bảo vệ gói tin)
    packet, des_key, ciphertext_with_iv, plaintext_hash = build_sender_payload(plaintext, sender_private_key)
    
    # SỬA Ở ĐÂY: Hàm parse mới trả về (des_key, ciphertext_with_iv, signature) 
    # Ta hứng biến 'signature' thay cho 'encrypted_des_key' cũ để tránh lệch dữ liệu log
    _, _, signature = parse_secure_packet(packet)

    send_packet(SERVER_IP, DATA_PORT, packet)

    # SỬA ĐỔI LOG: Cập nhật lại các dòng log hiển thị cho đúng bản chất Chữ ký số RSA
    lines = [
        "[+] Đã tính SHA-256 của bản tin gốc.",
        "[+] Đã sinh DES key và IV ngẫu nhiên.",
        "[+] Đã mã hóa bản tin bằng DES-CBC.",
        "[+] Đã ký số (Digital Signature) lên gói tin bằng RSA Private Key của Sender.",
        "[+] Đã gửi gói dữ liệu an toàn qua socket.",
        f"Server: {SERVER_IP}",
        f"Data port: {DATA_PORT}",
        f"Sender Private Key dùng để ký: {SENDER_PRIVATE_KEY}",
        f"Plaintext length: {len(plaintext)} bytes",
        f"DES key length: {len(des_key)} bytes",
        f"Signature length (RSA 2048): {len(signature)} bytes", # Đổi từ encrypted_des_key sang signature
        f"Ciphertext length including IV: {len(ciphertext_with_iv)} bytes",
        f"SHA-256 (Mã băm gốc): {plaintext_hash.hex()}",
    ]

    for line in lines:
        print(line)

    if LOG_FILE:
        Path(LOG_FILE).parent.mkdir(parents=True, exist_ok=True)
        Path(LOG_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()