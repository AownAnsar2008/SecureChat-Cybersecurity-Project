import socket
import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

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

    # Generate client's DH private and public values
    private_key = int.from_bytes(os.urandom(32), "big")
    private_key = 2 + private_key % (DH_PRIME - 3)

    client_public = pow(DH_GENERATOR, private_key, DH_PRIME)
    client_public_bytes = client_public.to_bytes(DH_LENGTH, "big")

    # Send client's DH public value
    send_msg(sock, client_public_bytes)

    # Receive server's DH public value and RSA signature
    response = recv_msg(reader)

    if response is None:
        raise ConnectionError("Server disconnected during key exchange.")

    # Load trusted server RSA public key
    with open("server_public.pem", "rb") as key_file:
        rsa_public_key = load_pem_public_key(key_file.read())

    signature_length = rsa_public_key.key_size // 8

    if len(response) != DH_LENGTH + signature_length:
        raise ValueError("Invalid server handshake response.")

    server_public_bytes = response[:DH_LENGTH]
    signature = response[DH_LENGTH:]

    server_public = int.from_bytes(server_public_bytes, "big")

    if not 2 <= server_public <= DH_PRIME - 2:
        raise ValueError("Invalid server DH public value.")

    if pow(server_public, DH_Q, DH_PRIME) != 1:
        raise ValueError("Server DH public value is not in the expected subgroup.")

    # Reconstruct the exact data signed by the server
    handshake_data = (
        b"XYZ University Chat Authenticated DH v1" +
        client_public_bytes +
        server_public_bytes
    )

    # Verify server's RSA-PSS signature
    try:
        rsa_public_key.verify(
            signature,
            handshake_data,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    except Exception as e:
        raise ValueError("Server authentication failed!") from e

    print("[+] Server RSA signature verified successfully.")

    # Calculate shared secret only after authentication
    shared_secret = pow(server_public, private_key, DH_PRIME)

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


def create_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(('192.168.200.1', 8080))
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