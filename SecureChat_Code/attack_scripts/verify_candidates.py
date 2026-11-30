import hashlib
with open("users_original_copy.txt") as f:
    users = [line.strip().split(":") for line in f if line.strip()]

with open("test_passwords.txt") as f:
    candidates = [line.rstrip("\n") for line in f]

for username, salt, stored_hash in users:
    found = False

    for password in candidates:
        calculated = hashlib.sha256(
            bytes.fromhex(salt) + password.encode("utf-8")
        ).hexdigest()

        if calculated == stored_hash:
            print(f"{username}: MATCH FOUND")
            found = True
            break

    if not found:
        print(f"{username}: NO MATCH")
