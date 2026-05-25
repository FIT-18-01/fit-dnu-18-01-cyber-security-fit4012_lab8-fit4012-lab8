import hashlib
import os
import struct
from pathlib import Path
from typing import Tuple
from Crypto.Cipher import DES
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad

# SỬA ĐỔI CHÍNH: Import mô-đun chuyên dụng cho Chữ ký số RSA để sửa lỗi "This is not a private key"
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

DES_BLOCK_SIZE = 8
DES_KEY_SIZE = 8
DES_IV_SIZE = 8
RSA_KEY_SIZE = 2048
LENGTH_HEADER_SIZE = 4
SHA256_DIGEST_SIZE = 32

def sha256_digest(data: bytes) -> bytes:
    """Return SHA-256 digest bytes for the original plaintext."""
    return hashlib.sha256(data).digest()

def generate_des_key_iv() -> Tuple[bytes, bytes]:
    """Generate a random DES key and CBC IV, each 8 bytes."""
    return os.urandom(DES_KEY_SIZE), os.urandom(DES_IV_SIZE)

def validate_des_key_iv(des_key: bytes, iv: bytes) -> None:
    if len(des_key) != DES_KEY_SIZE:
        raise ValueError("DES key phải dài đúng 8 byte.")
    if len(iv) != DES_IV_SIZE:
        raise ValueError("IV của DES-CBC phải dài đúng 8 byte.")

def encrypt_des_cbc(
    plaintext: bytes,
    des_key: bytes | None = None,
    iv: bytes | None = None,
) -> Tuple[bytes, bytes, bytes]:
    if des_key is None or iv is None:
        des_key, iv = generate_des_key_iv()

    validate_des_key_iv(des_key, iv)
    cipher_des = DES.new(des_key, DES.MODE_CBC, iv)
    encrypted_body = cipher_des.encrypt(pad(plaintext, DES_BLOCK_SIZE))
    return des_key, iv, iv + encrypted_body

def decrypt_des_cbc(des_key: bytes, ciphertext_with_iv: bytes) -> bytes:
    if len(des_key) != DES_KEY_SIZE:
        raise ValueError("DES key phải dài đúng 8 byte.")
    if len(ciphertext_with_iv) <= DES_IV_SIZE:
        raise ValueError("Ciphertext phải gồm IV và phần bản mã.")

    iv = ciphertext_with_iv[:DES_IV_SIZE]
    encrypted_body = ciphertext_with_iv[DES_IV_SIZE:]

    if len(encrypted_body) % DES_BLOCK_SIZE != 0:
        raise ValueError("Phần bản mã DES-CBC phải có độ dài là bội số của 8 byte.")

    cipher_des = DES.new(des_key, DES.MODE_CBC, iv)
    return unpad(cipher_des.decrypt(encrypted_body), DES_BLOCK_SIZE)

def generate_rsa_keypair(private_path: str | Path, public_path: str | Path) -> None:
    private_path = Path(private_path)
    public_path = Path(public_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)

    key = RSA.generate(RSA_KEY_SIZE)
    private_path.write_bytes(key.export_key())
    public_path.write_bytes(key.publickey().export_key())

def load_public_key(path: str | Path):
    return RSA.import_key(Path(path).read_bytes())

def load_private_key(path: str | Path):
    return RSA.import_key(Path(path).read_bytes())

# =========================================================================
# SỬA ĐỔI LUỒNG: Chuyển đổi sang Chữ ký số (Digital Signature) đúng nghĩa
# =========================================================================

def sign_data_rsa(data_to_sign: bytes, sender_private_key) -> bytes:
    """
    Ký số lên dữ liệu bằng Private Key của Sender.
    Gói tin truyền đi lúc này thay vì gửi Khóa DES mã hóa, ta sẽ gửi Khóa DES thuần 
    và dùng RSA để tạo Chữ ký bảo vệ toàn vẹn gói tin.
    """
    h = SHA256.new(data_to_sign)
    signature = pkcs1_15.new(sender_private_key).sign(h)
    return signature

def verify_signature_rsa(data_to_verify: bytes, signature: bytes, sender_public_key) -> bool:
    """
    Xác thực chữ ký số bằng Public Key của Sender (Đúng sơ đồ bóc tách của cô giáo).
    """
    h = SHA256.new(data_to_verify)
    try:
        pkcs1_15.new(sender_public_key).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False

# =========================================================================

def pack_length(data: bytes) -> bytes:
    if len(data) <= 0:
        raise ValueError("Không được đóng gói dữ liệu rỗng.")
    return struct.pack("!I", len(data))

def parse_length_header(header: bytes) -> int:
    if len(header) != LENGTH_HEADER_SIZE:
        raise ValueError("Length header phải dài đúng 4 byte.")
    length = struct.unpack("!I", header)[0]
    if length <= 0:
        raise ValueError("Length header phải lớn hơn 0.")
    return length

def build_secure_packet(des_key: bytes, ciphertext_with_iv: bytes, signature: bytes) -> bytes:
    """
    Cấu trúc lại Packet Lab 8 theo Chữ ký số:
    [len_key][des_key_thuần][len_cipher][ciphertext_with_iv][signature_rsa_32_or_256_bytes]
    """
    return (
        pack_length(des_key)
        + des_key
        + pack_length(ciphertext_with_iv)
        + ciphertext_with_iv
        + signature
    )

def parse_secure_packet(packet: bytes) -> Tuple[bytes, bytes, bytes]:
    cursor = 0

    key_len = parse_length_header(packet[cursor:cursor + LENGTH_HEADER_SIZE])
    cursor += LENGTH_HEADER_SIZE
    des_key = packet[cursor:cursor + key_len]
    cursor += key_len

    cipher_len = parse_length_header(packet[cursor:cursor + LENGTH_HEADER_SIZE])
    cursor += LENGTH_HEADER_SIZE
    ciphertext_with_iv = packet[cursor:cursor + cipher_len]
    cursor += cipher_len

    # Đọc phần chữ ký số còn lại cuối gói tin
    signature = packet[cursor:]
    return des_key, ciphertext_with_iv, signature

def build_sender_payload(plaintext: bytes, sender_private_key) -> Tuple[bytes, bytes, bytes, bytes]:
    # 1. Tính mã băm gốc bản tin
    plaintext_hash = sha256_digest(plaintext)
    # 2. Mã hóa dữ liệu bằng DES
    des_key, _iv, ciphertext_with_iv = encrypt_des_cbc(plaintext)
    
    # 3. Tiến hành KÝ SỐ lên chuỗi kết hợp bao gồm cả khóa DES để bảo vệ toàn vẹn bằng Private Key của Sender
    data_to_sign = des_key + ciphertext_with_iv + plaintext_hash
    signature = sign_data_rsa(data_to_sign, sender_private_key)
    
    packet = build_secure_packet(des_key, ciphertext_with_iv, signature)
    return packet, des_key, ciphertext_with_iv, plaintext_hash

def open_receiver_payload(packet: bytes, sender_public_key) -> Tuple[bytes, bool]:
    # 1. Bóc tách gói tin an toàn
    des_key, ciphertext_with_iv, signature = parse_secure_packet(packet)
    # 2. Giải mã dữ liệu qua DES-CBC trước
    plaintext = decrypt_des_cbc(des_key, ciphertext_with_iv)
    # 3. Tính mã băm máy nhận
    calculated_hash = sha256_digest(plaintext)
    
    # 4. Xác thực chữ ký số bằng Public Key của Sender xem có trùng khớp không
    data_to_verify = des_key + ciphertext_with_iv + calculated_hash
    signature_valid = verify_signature_rsa(data_to_verify, signature, sender_public_key)
    
    return plaintext, signature_valid

def recv_exact(conn, n: int) -> bytes:
    if n <= 0:
        raise ValueError("Số byte cần nhận phải lớn hơn 0.")
    chunks = []
    received = 0
    while received < n:
        chunk = conn.recv(n - received)
        if not chunk:
            raise ConnectionError("Kết nối bị đóng trước khi nhận đủ dữ liệu.")
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)

def recv_secure_packet(conn) -> bytes:
    # Đọc tuần tự cấu trúc tiêu đề gói tin từ mạng Socket
    key_len_header = recv_exact(conn, LENGTH_HEADER_SIZE)
    key_len = parse_length_header(key_len_header)
    des_key = recv_exact(conn, key_len)

    cipher_len_header = recv_exact(conn, LENGTH_HEADER_SIZE)
    cipher_len = parse_length_header(cipher_len_header)
    ciphertext_with_iv = recv_exact(conn, cipher_len)

    # Chữ ký RSA 2048-bit luôn có độ dài cố định là 256 bytes
    signature = recv_exact(conn, 256)
    return key_len_header + des_key + cipher_len_header + ciphertext_with_iv + signature