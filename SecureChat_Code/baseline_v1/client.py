import socket
import base64
import os
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

DH_PRIME = 23
DH_GENERATOR = 5


def send_msg(sock, data):
    sock.sendall(base64.b64encode(data) + b"\n")


def recv_msg(reader):
    line = reader.readline()
    if not line:
        return None
    return base64.b64decode(line.strip())


def perform_key_exchange(sock, reader):
    private_key = 2 + int.from_bytes(os.urandom(2), "big") % (DH_PRIME - 3)
    public_key = pow(DH_GENERATOR, private_key, DH_PRIME)

    send_msg(sock, bytes([public_key]))

    server_public_bytes = recv_msg(reader)
    if server_public_bytes is None:
        raise ConnectionError("Server disconnected during key exchange.")
    if len(server_public_bytes) != 1 or not 2 <= server_public_bytes[0] <= DH_PRIME - 1:
        raise ValueError("Invalid server DH public value.")

    shared_secret = pow(server_public_bytes[0], private_key, DH_PRIME)

    shared_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"XYZ University Chat Classic DH AES Key"
    ).derive(shared_secret.to_bytes(1, "big"))

    return shared_key


def encrypt_message(key: bytes, plaintext: bytes) -> bytes:
    iv = os.urandom(16)
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded_plaintext = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
    ).encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()
    return iv + ciphertext


def decrypt_message(key: bytes, data: bytes) -> bytes:
    if len(data) < 32 or len(data[16:]) % 16:
        raise ValueError("Ciphertext too short")
    iv = data[:16]
    ciphertext = data[16:]
    decryptor = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
    ).decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    return unpadder.update(padded_plaintext) + unpadder.finalize()


def create_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(('localhost', 8080))
    return sock


def main():
    print("\n\t>>>>>>>>>> XYZ University Chat Client <<<<<<<<<<\n\n")
    sock = create_socket()
    reader = sock.makefile('rb')

    try:
        shared_key = perform_key_exchange(sock, reader)
        print("Secure session key established.\n")

        # ========== Registration / Login ==========
        while True:
            # Receive menu
            menu_data = recv_msg(reader)
            if menu_data is None:
                print("Server closed the connection.")
                return
            menu = decrypt_message(shared_key, menu_data).decode()
            print(menu)

            choice = input("Your choice: ").strip()
            send_msg(sock, encrypt_message(shared_key, choice.encode()))

            if choice == "3":
                bye_data = recv_msg(reader)
                if bye_data:
                    print(decrypt_message(shared_key, bye_data).decode())
                return

            # Username
            prompt = decrypt_message(shared_key, recv_msg(reader)).decode()
            print(prompt)
            username = input()
            send_msg(sock, encrypt_message(shared_key, username.encode()))

            # Password
            prompt = decrypt_message(shared_key, recv_msg(reader)).decode()
            print(prompt)
            password = input()
            send_msg(sock, encrypt_message(shared_key, password.encode()))

            # Server reply
            reply = decrypt_message(shared_key, recv_msg(reader)).decode()
            print(reply)

            if "Login successful" in reply:
                break   # enter chat

        # ========== Encrypted chat ==========
        while True:
            message = input("You (Client): ")
            send_msg(sock, encrypt_message(shared_key, message.encode()))

            if message == "bye":
                print("You disconnected from the chat.")
                break

            reply = recv_msg(reader)
            if reply is None:
                print("Server closed the connection.")
                break

            try:
                print(decrypt_message(shared_key, reply).decode())
            except Exception as e:
                print(f"[!] Decryption failed: {e}")
                break

    finally:
        reader.close()
        sock.close()


if __name__ == "__main__":
    main()