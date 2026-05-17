"""
Client class for interacting with the KDC and peer clients.
Supports:
 - Registration
 - Session setup via RSA and Caesar ciphers
 - Forwarding tickets and challenges through the KDC
 - Polling for and handling incoming tickets/challenges
"""
import json
import random
import urllib.request
import time
from crypto import generate_rsa_keys, rsa_decrypt, caesar_encrypt, caesar_decrypt

class Client:
    """
    Represents a client that can register with the KDC, request sessions,
    and perform mutual authentication with another client.
    """
    base_url = 'http://localhost:8000'

    def __init__(self, name):
        """Initialize with a unique username and RSA key pair."""
        self.name = name
        self.priv, self.pub = generate_rsa_keys()
        self.session_key = None
        self.peer = None

    def register(self):
        """Register this client's public key with the KDC."""
        print(f"[{self.name}] Registering with KDC...")
        self._post('/register', {'username': self.name, 'pub_key': list(self.pub)})

    def request_session(self, target, timeout=5):
        """
        Perform a session request with another user:
          1. Send nonce to KDC.
          2. Decrypt KDC response (contains nonce verification, session_key, target).
          3. Forward the encrypted ticket to the target via KDC.
          4. Send a Caesar-encrypted nonce challenge and wait for response.
        """
        print(f"[{self.name}] Requesting session with {target}...")
        nonce = random.randint(1000, 9999)
        response = self._post('/request_session', {
            'requester': self.name,
            'target': target,
            'nonce': nonce
        })

        # Decrypt KDC's encrypted_part (nonce|session_key|target)
        decrypted_int = rsa_decrypt(response['encrypted_part'], self.priv)
        parts = decrypted_int.to_bytes((decrypted_int.bit_length()+7)//8, 'big').decode().split('|')
        assert int(parts[0]) == nonce, 'Nonce mismatch'
        self.session_key, self.peer = int(parts[1]), parts[2]
        print(f"[{self.name}] Received session_key={self.session_key}, peer={self.peer}")

        # Forward RSA ticket to peer
        self._forward(ticket=response['ticket'])

        # Generate and send Caesar nonce challenge
        challenge = random.randint(1000, 9999)
        cipher = caesar_encrypt(str(challenge), self.session_key)
        print(f"[{self.name}] Sending Caesar challenge: {cipher}")
        self._forward(message=cipher)

        # Wait for Caesar response
        deadline = time.time() + timeout
        reply = None
        while time.time() < deadline:
            msgs = self.poll()
            if msgs:
                reply = msgs[0]
                break
            time.sleep(0.1)
        assert reply, 'No challenge response received'

        decrypted_challenge = caesar_decrypt(reply, self.session_key)
        print(f"[{self.name}] Received and decrypted response: {decrypted_challenge}")
        assert int(decrypted_challenge) == challenge - 1, 'Mutual authentication failed'
        print(f"[{self.name}] Session with {self.peer} established\n")

    def handle_messages(self):
        """
        Poll for messages (tickets or Caesar challenges) and process them.
        Returns True if a challenge was handled (so the listener loop can exit).
        """
        msgs = self.poll()
        for msg in msgs:
            if msg.startswith('TICKET:'):
                # Decrypt RSA ticket to extract session_key and requester
                tk = int(msg.split(':', 1)[1])
                decrypted_int = rsa_decrypt(tk, self.priv)
                session_str, requester = decrypted_int.to_bytes((decrypted_int.bit_length()+7)//8, 'big').decode().split('|')
                self.session_key, self.peer = int(session_str), requester
                print(f"[{self.name}] Received ticket: session_key={self.session_key}, requester={self.peer}")
            else:
                # Received Caesar challenge: respond with (challenge-1)
                print(f"[{self.name}] Received Caesar challenge: {msg}")
                value = int(caesar_decrypt(msg, self.session_key))
                response = caesar_encrypt(str(value - 1), self.session_key)
                print(f"[{self.name}] Responding to challenge: {response}")
                self._forward(message=response)
                return True
        return False

    def _forward(self, ticket=None, message=None):
        """Helper to send tickets or messages to a peer via the KDC."""
        data = {'target': self.peer}
        if ticket is not None:
            data['ticket'] = ticket
        if message is not None:
            data['message'] = message
        self._post('/forward', data)

    def poll(self):
        """Poll the KDC for any pending messages for this user."""
        return self._get(f'/get_messages?user={self.name}').get('messages', [])

    def _post(self, path, body):
        """Internal helper for HTTP POST with JSON"""
        req = urllib.request.Request(
            Client.base_url + path,
            data=json.dumps(body).encode(),
            headers={'Content-Type': 'application/json'}
        )
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode())

    def _get(self, path):
        """Internal helper for HTTP GET expecting JSON"""
        with urllib.request.urlopen(Client.base_url + path) as resp:
            return json.loads(resp.read().decode())