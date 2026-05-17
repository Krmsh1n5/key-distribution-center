"""
Key Distribution Center (KDC) server implementation.
Provides:
 - User registration with RSA public key storage (persisted in JSON)
 - Session key generation for requester/target pairs (using random Caesar shifts)
 - Forwarding of encrypted tickets and Caesar challenges
 - Persistent message queues for clients to poll
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import random
import os
from crypto import rsa_encrypt

# JSON file storing users' public keys and pending messages
data_file = 'kdc_data.json'

# Enable immediate socket reuse to avoid port-binding errors
grp = HTTPServer
grp.allow_reuse_address = True


def load_file():
    """
    Load the JSON file on startup, reconstructing pub_key tuples.
    Returns:
        dict: {'users': {username: {'pub_key': (e,n)}}, 'messages': {username: [msgs]}}
    """
    if os.path.exists(data_file):
        with open(data_file, 'r') as f:
            data = json.load(f)
            # Convert pub_key lists back to tuples
            for user, info in data['users'].items():
                info['pub_key'] = tuple(info['pub_key'])
            return data
    return {'users': {}, 'messages': {}}


def save_file(in_memory_data):
    """
    Persist the in-memory data to JSON file, converting pub_key tuples to lists.
    """
    serial = {
        'users': {u: {'pub_key': list(info['pub_key'])} for u, info in in_memory_data['users'].items()},
        'messages': in_memory_data['messages']
    }
    with open(data_file, 'w') as f:
        json.dump(serial, f)


# Initialize or load persistent json file
loaded_json_file = load_file()


class KDCHandler(BaseHTTPRequestHandler):
    """
    HTTP request handler for the KDC.
    Supports POST /register, /request_session, /forward, and GET /get_messages.
    """

    def _parse(self):
        """
        Read and parse JSON request body.
        """
        length = int(self.headers.get('Content-Length', 0))
        if length:
            return json.loads(self.rfile.read(length).decode('utf-8'))
        return {}

    def do_POST(self):
        data = self._parse()
        print(f"[KDC] POST {self.path}: {data}")

        # 1. User registration
        if self.path == '/register':
            user = data['username']
            loaded_json_file['users'][user] = {'pub_key': tuple(data['pub_key'])}
            loaded_json_file['messages'][user] = []
            save_file(loaded_json_file)
            print(f"[KDC] Registered user '{user}'")
            return self._respond(200, {'status': 'registered'})

        # 2. Session key request
        if self.path == '/request_session':
            requester = data['requester']
            target = data['target']
            nonce = data['nonce']
            # Generate a small Caesar-shift session key
            session_key = random.randint(1, 25)
            # Build and RSA-encrypt the part for the requester
            part = f"{nonce}|{session_key}|{target}".encode('utf-8')
            m_int = int.from_bytes(part, 'big')
            encrypted_part = rsa_encrypt(m_int, loaded_json_file['users'][requester]['pub_key'])
            # Build and RSA-encrypt the ticket for the target
            ticket_str = f"{session_key}|{requester}".encode('utf-8')
            t_int = int.from_bytes(ticket_str, 'big')
            ticket = rsa_encrypt(t_int, loaded_json_file['users'][target]['pub_key'])
            print(f"[KDC] Issued session_key={session_key} for {requester}<->{target}")
            return self._respond(200, {
                'encrypted_part': encrypted_part,
                'ticket': ticket
            })

        # 3. Forward tickets or encrypted messages
        if self.path == '/forward':
            target = data['target']
            if 'ticket' in data:
                entry = 'TICKET:' + str(data['ticket'])
                print(f"[KDC] Forwarding ticket to {target}")
            else:
                entry = data.get('message', '')
                print(f"[KDC] Forwarding message to {target}: {entry}")
            loaded_json_file['messages'].setdefault(target, []).append(entry)
            save_file(loaded_json_file)
            return self._respond(200, {'status': 'forwarded'})

        # Unknown endpoint
        return self._respond(404, {'error': 'not found'})

    def do_GET(self):
        # 4. Client polling for messages
        if self.path.startswith('/get_messages'):
            user = self.path.split('=')[1]
            msgs = loaded_json_file['messages'].get(user, [])
            print(f"[KDC] {user} polls messages: {msgs}")
            # Clear queue after delivery
            loaded_json_file['messages'][user] = []
            save_file(loaded_json_file)
            return self._respond(200, {'messages': msgs})

        return self._respond(404, {'error': 'not found'})

    def _respond(self, code, payload):
        """
        Helper to send JSON responses.
        """
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode('utf-8'))


if __name__ == '__main__':
    print('Starting KDC on http://localhost:8000')
    server = HTTPServer(('localhost', 8000), KDCHandler)
    server.serve_forever()