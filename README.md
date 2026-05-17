# Key Distribution Center (KDC)

A simplified Key Distribution Center system that enables secure communication between clients using **RSA asymmetric encryption** for key exchange and **Caesar cipher** for mutual authentication and lightweight messaging. Designed for educational purposes, it illustrates core concepts of cryptography, session management, and centralized trust models.

**Authors:** Kuramshin Dmitriy, Yalchin Kamal, Torres Luis Markus

---

## Overview

The system consists of five components:

| File | Description |
|------|-------------|
| `crypto.py` | RSA and Caesar cipher implementations |
| `kdc_server.py` | Server-side logic (registration, session requests, message forwarding) |
| `client.py` | Client-side logic (registration, session initiation, message handling) |
| `main.py` | Demonstration of multiple user exchanges |
| `kdc_data.json` | Persistent storage for public keys and message queues |

---

## Architecture

### KDC Server
- Acts as a trusted intermediary: stores client public keys, generates session keys, and routes encrypted tickets/challenges.
- Uses RSA to encrypt session keys for clients and manages message queues for asynchronous communication.

### Client
- Registers RSA keys with the KDC, requests sessions, and handles mutual authentication via Caesar cipher challenges.
- Encrypts/decrypts messages using session keys derived from the KDC.

### Cryptography (`crypto.py`)
- **RSA**: Generates primes (Miller-Rabin primality test), creates key pairs, encrypts/decrypts session keys via modular exponentiation.
- **Caesar Cipher**: Symmetric encryption for challenge-response authentication and message obfuscation.

> **Note:** This uses 64-bit primes, which are insecure for real-world use. Production RSA uses 1024+ bits.

---

## How It Works

### Session Setup Flow

1. **Registration** — Client generates an RSA key pair and posts its public key to the KDC.
2. **Session Request** — Requester (e.g., Alice) sends a nonce + target name to the KDC.
3. **KDC Response** — KDC generates a random Caesar-shift session key and returns:
   - `encrypted_part`: `{nonce}|{session_key}|{target}` RSA-encrypted with Alice's public key.
   - `ticket`: `{session_key}|{requester}` RSA-encrypted with Bob's public key.
4. **Ticket Forwarding** — Alice decrypts her part, verifies the nonce, and forwards the ticket to Bob via the KDC.
5. **Mutual Authentication** — Alice sends a Caesar-encrypted challenge number. Bob decrypts it, subtracts 1, re-encrypts, and sends it back. Alice verifies the response to confirm shared knowledge of the session key.
6. **Secure Messaging** — Both parties encrypt messages using the Caesar cipher with the session key as the shift.

### Message Queue

The KDC stores pending messages (tickets and challenges) per user in `kdc_data.json`. Clients poll `/get_messages` to retrieve them; the queue is cleared after delivery.

```json
{
  "users": {
    "alice": { "pub_key": [e, n] }
  },
  "messages": {
    "alice": []
  }
}
```

---

## Cryptography Details

### RSA Key Generation

```python
def generate_rsa_keys(bits=64):
    p = generate_prime(bits)
    q = generate_prime(bits)
    n = p * q
    phi = (p-1) * (q-1)
    e = 65537
    if gcd(e, phi) != 1:
        e = 3
        while gcd(e, phi) != 1 and e < phi:
            e += 2
    d = pow(e, -1, phi)
    return (e, n), (d, n)
```

- Encrypt: `c = m^e mod n`
- Decrypt: `m = c^d mod n`

### Miller-Rabin Primality Test

Used to probabilistically determine if a candidate number is prime. Passing multiple rounds (default: 5) gives >99.999% confidence. The implementation first eliminates candidates divisible by small primes `[2, 3, 5, 7, 11, 13, 17, 19, 23, 29]`, then applies the full Miller-Rabin test.

### Caesar Cipher

```python
def caesar_encrypt(text, shift):
    result = []
    for char in text:
        if char.isupper():
            result.append(chr((ord(char) + shift - 65) % 26 + 65))
        elif char.islower():
            result.append(chr((ord(char) + shift - 97) % 26 + 97))
        else:
            result.append(char)
    return ''.join(result)

def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)
```

---

## KDC Server Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/register` | Store client's RSA public key |
| `POST` | `/request_session` | Generate and distribute session key tickets |
| `POST` | `/forward` | Route tickets or Caesar challenges to a target's queue |
| `GET` | `/get_messages?user=<name>` | Return and clear pending messages for a client |

---

## Running the Project

The KDC server must be started before running the client demo.

**Terminal 1 — Start the KDC server:**
```bash
python kdc_server.py
```
Server starts at `http://localhost:8000`.

**Terminal 2 — Run the demo:**
```bash
python main.py
```

The demo instantiates three clients (`kamal`, `markus`, `dima`), registers them with the KDC, and runs encrypted sessions between each pair:

- Kamal → Markus: `"Hi Markus, this is Kamal!"`
- Markus → Dima: `"Hey Dima, this is Markus!"`
- Dima → Kamal: `"Hello Kamal, this is Dima!"`

Each session performs the full RSA key exchange, mutual Caesar authentication, and encrypted messaging.
