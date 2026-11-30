# Secure Chat System: Baseline and Hardened Builds

**Course:** CY2004 Cyber Security, FAST School of Computing, NUCES
**Team:** Hassan Liaqat (25I-2138), Aown Ansar (25I-2148), Huzaifa Anwar (25I-2152), Kamran (25I-2111)
**Section / Instructor:** CY-A / Mehmood Ul Hassan

A client-server chat application built in Python. It exists in two versions so that
the attacks (Phase D) can be run against a weak build and then re-run against a fixed one.

> **Ethics notice.** All attack scripts and captures were produced inside an isolated
> VMware host-only lab, against our own build only. Run the attack scripts only in an
> isolated lab on systems you own.

## 1. Folder layout

```
SecureChat_Code/
├── README.md
├── baseline_v1/            Phase A build (frozen, intentionally weak)
│   ├── client.py
│   ├── server.py
│   └── users.txt           sample credential file
├── hardened/               Phase D build (fixed)
│   ├── client.py
│   ├── server.py
│   ├── users.txt           sample Argon2id credential file
│   └── keys/
│       ├── server_private.pem   server only
│       └── server_public.pem    client trust anchor
├── attack_scripts/         Hashcat helpers and DH key-recovery script
└── evidence/               Wireshark captures (.pcapng) and cracking test files
```

## 2. The two builds

| | Baseline (`baseline_v1/`) | Hardened (`hardened/`) |
|---|---|---|
| Key exchange | Diffie-Hellman, p = 23, g = 5, unauthenticated | DH Group 14 (2048-bit, RFC 3526), g = 2, signed with RSA-3072 PSS (SHA-256) |
| Key derivation | HKDF-SHA256, 32-byte output, salt = None | HKDF-SHA256 over the full-size shared secret |
| Encryption | AES-256-CBC, PKCS7, random 16-byte IV, no integrity | AES-256-GCM, random 12-byte nonce, 16-byte tag |
| Password storage | Salted SHA-256 (`user:salt_hex:hash_hex`) | Argon2id (64 MiB, 3 iterations, parallelism 4) |
| Server authentication | None | Client pins the server's RSA public key |

The baseline weaknesses are deliberate. They are the findings analysed in Phase B and
attacked and fixed in Phase D. Do not use the baseline for anything real.

## 3. Requirements

- Python 3.9 or newer
- Libraries:

```
pip install cryptography argon2-cffi
```

The baseline uses only `cryptography`. The hardened build also needs `argon2-cffi`.

## 4. Running the baseline

Open two terminals inside `baseline_v1/`.

**Terminal 1, server**
```
python server.py
```
It listens on TCP port 8080 on all interfaces.

**Terminal 2, client**
```
python client.py
```
The client connects to `localhost:8080`. Choose register or login at the prompt, enter
a username and password, then chat. Type `bye` to end the session.

The server operator types the replies at the server terminal (`You (Server): `).
Registered users are saved in `users.txt` as `username:salt_hex:hash_hex`.

## 5. Running the hardened build

Open two terminals inside `hardened/`.

1. **Keys.** Make sure `keys/server_private.pem` and `keys/server_public.pem` exist.
   The server reads `keys/server_private.pem`. The client reads `server_public.pem`
   from the folder it is started in, so copy `server_public.pem` next to `client.py`
   (the client must never receive the private key).
2. **Server address.** In `client.py` the server address is set to the lab address
   `192.168.200.1`. For a single-machine test, change the line
   `sock.connect(('192.168.200.1', 8080))` to `sock.connect(('localhost', 8080))`.
3. Start the server: `python server.py`
4. Start the client: `python client.py`

A client holding a different server public key fails the handshake with
`Server authentication failed!`. This is the expected result of the authentication fix.

To generate a fresh RSA key pair (3072-bit):

```
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out keys/server_private.pem
openssl pkey -in keys/server_private.pem -pubout -out keys/server_public.pem
```

## 6. Attack scripts and evidence (Phase D)

| Path | Purpose |
|---|---|
| `attack_scripts/convert_hashes.py` | Converts `users.txt` records into Hashcat format (mode 1420, SHA-256 with prepended salt) |
| `attack_scripts/verify_candidates.py` | Checks recovered passwords against the stored hashes |
| `attack_scripts/` (DH script) | Brute-forces the DH private exponents for p = 23 and derives the AES key |
| `evidence/wireshark/baseline_mitm/` | Captures of the baseline handshake and ARP-spoofing MITM tests |
| `evidence/wireshark/hardened_mitm/` | Capture of the ARP-spoofing re-test against the hardened build |
| `evidence/baseline_password_cracking/` | Baseline hashes and test wordlist |
| `evidence/hardened_password_cracking/` | Argon2id hashes and test candidates |

Tools used: Wireshark, `arpspoof` (dsniff), Hashcat 7.1.2, Python. Lab: VMware host-only
network (VMnet2), Windows 11 host as server (192.168.200.1), Kali Linux client
(192.168.200.130) and attacker (192.168.200.128).

## 7. Known limitations of the hardened build

- ARP spoofing is not prevented, only made useless for reading traffic.
- Only the server is authenticated; clients are not.
- The server private key is stored unencrypted on disk.
- No login rate limiting, input validation or resource limits (VULN-04, 05 and 06 deferred).

See the consolidated report for the full analysis.

## 8. Generative AI note

Generative AI (ChatGPT, Grok) was used as a learning and debugging aid, as declared in
the report. All design decisions and the implementation are the team's own.
