from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import socket
import threading
import base64
import hashlib

# RFC 3526 - 2048-bit MODP Group 14
DH_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16
)

DH_GENERATOR = 2
DH_Q = (DH_PRIME - 1) // 2
DH_LENGTH = (DH_PRIME.bit_length() + 7) // 8


def send_msg(sock, data):
    sock.sendall(base64.b64encode(data) + b"\n")


def recv_msg(reader):
    line = reader.readline()
    if not line:
        return None
    return base64.b64decode(line.strip())


def perform_key_exchange(sock, reader):

    # Generate server's DH private and public values
    private_key = int.from_bytes(os.urandom(32), "big")
    private_key = 2 + private_key % (DH_PRIME - 3)

    server_public = pow(DH_GENERATOR, private_key, DH_PRIME)

    # Receive client's DH public value
    client_public_bytes = recv_msg(reader)

    if client_public_bytes is None:
        raise ConnectionError("Client disconnected during key exchange.")

    if len(client_public_bytes) != DH_LENGTH:
        raise ValueError("Invalid client DH public value length.")

    client_public = int.from_bytes(client_public_bytes, "big")

    if not 2 <= client_public <= DH_PRIME - 2:
        raise ValueError("Invalid client DH public value.")

    if pow(client_public, DH_Q, DH_PRIME) != 1:
        raise ValueError("Client DH public value is not in the expected subgroup.")

    # Create signed handshake data
    server_public_bytes = server_public.to_bytes(DH_LENGTH, "big")

    handshake_data = (
        b"XYZ University Chat Authenticated DH v1" +
        client_public_bytes +
        server_public_bytes
    )

    # Load server's RSA private key
    with open("keys/server_private.pem", "rb") as key_file:
        rsa_private_key = load_pem_private_key(
            key_file.read(),
            password=None
        )

    # Sign the handshake data
    signature = rsa_private_key.sign(
        handshake_data,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # Send server DH public value followed by signature
    send_msg(sock, server_public_bytes + signature)

    # Calculate shared secret
    shared_secret = pow(client_public, private_key, DH_PRIME)

    # Derive session key
    shared_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"XYZ University Chat Authenticated DH AES Key"
    ).derive(shared_secret.to_bytes(DH_LENGTH, "big"))

    return shared_key


def encrypt_message(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    return nonce + ciphertext


def decrypt_message(key: bytes, data: bytes) -> bytes:
    if len(data) < 28:
        raise ValueError("Ciphertext too short")

    nonce = data[:12]
    ciphertext = data[12:]

    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)


# ---------- Password helpers (Argon2id) ----------
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

USERS_FILE = "users.txt"

password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16
)


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def save_user(username: str, password_hash: str):
    with open(USERS_FILE, "a") as f:
        f.write(f"{username}:{password_hash}\n")


def load_users():
    users = {}

    if not os.path.exists(USERS_FILE):
        return users

    with open(USERS_FILE, "r") as f:
        for line in f:
            line = line.strip()

            if not line:
                continue

            parts = line.split(":", 1)

            if len(parts) == 2:
                username, password_hash = parts
                users[username] = password_hash

    return users


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        return password_hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, ValueError):
        return False


def handle_client(client_socket, client_address):
    reader = client_socket.makefile('rb')

    try:
        shared_key = perform_key_exchange(client_socket, reader)
        print("Secure session key established with client.")

        # ========== Registration / Login ==========
        authenticated = False
        username = None

        while not authenticated:
            prompt = "Choose: 1) Register   2) Login   3) Exit"
            send_msg(client_socket, encrypt_message(shared_key, prompt.encode()))

            choice_data = recv_msg(reader)
            if choice_data is None:
                print(f"Client {client_address} disconnected.")
                return

            choice = decrypt_message(shared_key, choice_data).decode().strip()

            if choice == "3":
                send_msg(client_socket, encrypt_message(shared_key, b"Goodbye."))
                return

            # Username
            send_msg(client_socket, encrypt_message(shared_key, b"Enter username:"))
            user_data = recv_msg(reader)
            if user_data is None:
                return
            username = decrypt_message(shared_key, user_data).decode().strip()

            # Password
            send_msg(client_socket, encrypt_message(shared_key, b"Enter password:"))
            pass_data = recv_msg(reader)
            if pass_data is None:
                return
            password = decrypt_message(shared_key, pass_data).decode()

            users = load_users()

            if choice == "1":  # Register
                if username in users:
                    send_msg(client_socket, encrypt_message(shared_key, b"Username already exists. Try again."))
                    continue
                password_hash = hash_password(password)
                save_user(username, password_hash)
                send_msg(client_socket, encrypt_message(shared_key, b"Registration successful. You can now login."))
                print(f"New user registered: {username}")

            elif choice == "2":  # Login
                if username not in users:
                    send_msg(client_socket, encrypt_message(shared_key, b"Username not found."))
                    continue
                stored_hash = users[username]

                if verify_password(password, stored_hash):
                    send_msg(client_socket, encrypt_message(shared_key, b"Login successful. You may start chatting."))
                    authenticated = True
                    print(f"User '{username}' logged in from {client_address}")
                else:
                    send_msg(client_socket, encrypt_message(shared_key, b"Wrong password."))
            else:
                send_msg(client_socket, encrypt_message(shared_key, b"Invalid choice."))

        # ========== Encrypted chat (only after successful login) ==========
        while True:
            data = recv_msg(reader)
            if data is None:
                print(f"Client {client_address} disconnected.")
                break

            try:
                message = decrypt_message(shared_key, data).decode('utf-8')
            except Exception as e:
                print(f"[!] Decryption failed: {e}")
                break

            if message == "bye":
                print(f"Client '{username}' left the chat.")
                break

            print(f"{username}:", message)

            response = input("You (Server): ")
            out = (f"Server: {response}").encode('utf-8')
            send_msg(client_socket, encrypt_message(shared_key, out))

    except (ConnectionResetError, ConnectionAbortedError):
        print(f"Client {client_address} disconnected.")
        return
    finally:
        reader.close()
        client_socket.close()


def main():
    print("\n\t>>>>>>>>>> XYZ University Chat Server <<<<<<<<<<\n\n")
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(('', 8080))
    server_socket.listen(5)
    print("Server listening on port 8080. Waiting for connections...\n")

    try:
        while True:
            client_socket, client_address = server_socket.accept()
            print("Connected:", client_address)
            thread = threading.Thread(
                target=handle_client,
                args=(client_socket, client_address),
                daemon=True,
            )
            thread.start()
    except KeyboardInterrupt:
        print("\nServer shutting down.")
    finally:
        server_socket.close()


if __name__ == "__main__":
    main()