"""
Example usage of the KDC and Client classes.
Demonstrates multiple user registrations and session key exchanges.
"""
import threading
import time
from client import Client
from crypto import caesar_encrypt, caesar_decrypt

# Helper: start a listener for the responder only
def start_responder_listener(responder):
    """
    Launch a background thread that processes exactly one incoming session for the responder.
    Returns a Thread object.
    """
    def listen_once():
        # Wait until the responder handles a ticket and challenge
        while True:
            if responder.handle_messages():
                break
            time.sleep(0.1)
    thread = threading.Thread(target=listen_once, daemon=True)
    thread.start()
    return thread

def run_session(sender, receiver, text):
    """
    Run a session between two clients.
    """
    print(f"\n\n=== Session: {sender.name} -> {receiver.name} ===")
    
    # Start listener only for the responder
    responder_thread = start_responder_listener(receiver)

    # Initiator requests session (this will send ticket and challenge)
    sender.request_session(receiver.name)

    # Wait for the responder to finish mutual auth
    responder_thread.join(timeout=5)

    # Now send an application message over the established session
    cipher = caesar_encrypt(text, sender.session_key)
    print(f"{sender.name}->{receiver.name} encrypted: {cipher}")
    print(f"{receiver.name} decrypted  : {caesar_decrypt(cipher, receiver.session_key)}")

def main():
    """
    Main function to demonstrate the KDC and Client classes.
    Instantiates multiple clients, registers them with the KDC,
    and performs session key exchanges.
    """
    # Instantiate clients
    kamal = Client('kamal')
    markus = Client('markus')
    dima = Client('dima') 

    # Register all clients with the KDC
    for user in (kamal, markus, dima):
        user.register()
        
    # Perform exchanges between pairs
    pairs = [
        (kamal, markus, "Hi Markus, this is Kamal!"),
        (markus, dima, "Hey Dima, this is Markus!"),
        (dima, kamal, "Hello Kamal, this is Dima!"),
    ]

    for sender, receiver, text in pairs:
        run_session(sender, receiver, text)

    print('\n\nAll exchanges completed successfully.')
    
if __name__ == '__main__':
    main()