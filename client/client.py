import socketio
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import base64
import getpass
import json
import threading
import time
import sys
import logging
import hashlib
import os

class ChatClient:
    def __init__(self, server_url='http://localhost:5000', debug=False):
        self.server_url = server_url
        self.debug = debug
        self.setup_logging()
        
        # Extract host for key pinning
        self.server_host = server_url.replace('http://', '').replace('https://', '').split(':')[0]
        self.pinned_keys_file = f'pinned_keys_{self.server_host}.json'
        
        # Configure SocketIO client
        self.sio = socketio.Client(
            logger=self.debug,
            engineio_logger=self.debug,
            reconnection=True,
            reconnection_attempts=5,
            reconnection_delay=1,
            reconnection_delay_max=5
        )
        self.private_key = None
        self.public_key_pem = None
        self.session_token = None
        self.username = None
        self.authenticated = False
        self.server_public_key = None
        self.ready_for_auth = False
        self.tofu_completed = False  # Flag to track TOFU completion
        
        # Set up event handlers
        self.setup_event_handlers()
    
    def setup_logging(self):
        """Set up logging based on debug mode"""
        if self.debug:
            logging.basicConfig(level=logging.DEBUG)
            print("🔧 Debug mode enabled - showing all connection details")
        else:
            logging.basicConfig(level=logging.WARNING)
            print("💬 Normal mode - showing only chat messages")
    
    def calculate_fingerprint(self, public_key_pem):
        """Calculate SHA256 fingerprint of public key"""
        public_key_der = serialization.load_pem_public_key(public_key_pem.encode())
        public_key_der_bytes = public_key_der.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        fingerprint = hashlib.sha256(public_key_der_bytes).hexdigest()
        return fingerprint[:16].upper()  # First 16 chars for readability
    
    def load_pinned_keys(self):
        """Load pinned server keys"""
        if os.path.exists(self.pinned_keys_file):
            with open(self.pinned_keys_file, 'r') as f:
                return json.load(f)
        return {}
    
    def save_pinned_keys(self, pinned_keys):
        """Save pinned server keys"""
        with open(self.pinned_keys_file, 'w') as f:
            json.dump(pinned_keys, f, indent=2)
    
    def verify_server_key(self, server_public_key_pem):
        """Verify server public key using TOFU with key pinning"""
        fingerprint = self.calculate_fingerprint(server_public_key_pem)
        pinned_keys = self.load_pinned_keys()
        
        if self.server_host in pinned_keys:
            # Server already pinned - verify it matches
            if pinned_keys[self.server_host]['public_key'] == server_public_key_pem:
                if self.debug:
                    print(f"🔒 Server key verified for {self.server_host}")
                return True
            else:
                # Key changed - potential MitM attack
                print("🚨 SECURITY WARNING: Server key has changed!")
                print(f"Expected fingerprint: {pinned_keys[self.server_host]['fingerprint']}")
                print(f"Received fingerprint: {fingerprint}")
                print("This could be a man-in-the-middle attack!")
                response = input("Do you want to verify the new key? (y/N): ").lower().strip()
                if response == 'y':
                    return self.tofu_verification(server_public_key_pem, fingerprint)
                else:
                    print("Connection aborted for security reasons.")
                    return False
        else:
            # First time connecting - TOFU process
            return self.tofu_verification(server_public_key_pem, fingerprint)
    
    def tofu_verification(self, server_public_key_pem, fingerprint):
        """Trust-on-First-Use verification process"""
        print("\n🔐 FIRST TIME CONNECTION - SECURITY VERIFICATION REQUIRED")
        print("=" * 60)
        print(f"Server: {self.server_host}")
        print(f"Public Key Fingerprint: {fingerprint}")
        print("\n⚠️  SECURITY WARNING:")
        print("This is your first time connecting to this server.")
        print("To prevent man-in-the-middle attacks, you MUST verify this")
        print("fingerprint with the server owner through a trusted channel.")
        print("\nTrusted verification methods:")
        print("• Visit the server owner's website")
        print("• Check their social media posts")
        print("• Call them directly")
        print("• Use a previously established secure channel")
        print("\nThe server owner should have published this exact fingerprint.")
        
        while True:
            response = input("\nDo you trust this fingerprint? (y/n): ").lower().strip()
            if response == 'y':
                # Pin the key
                pinned_keys = self.load_pinned_keys()
                pinned_keys[self.server_host] = {
                    'public_key': server_public_key_pem,
                    'fingerprint': fingerprint,
                    'pinned_at': str(time.time())
                }
                self.save_pinned_keys(pinned_keys)
                print(f"✅ Server key pinned for {self.server_host}")
                return True
            elif response == 'n':
                print("❌ Connection aborted - fingerprint not trusted")
                return False
            else:
                print("Please enter 'y' or 'n'")
    
    def setup_event_handlers(self):
        """Set up WebSocket event handlers"""
        @self.sio.on('connect')
        def on_connect():
            if self.debug:
                print("🔗 Connected to server")
        
        @self.sio.on('server_info')
        def on_server_info(data):
            """Handle server public key and information"""
            if self.debug:
                print(f"🔧 DEBUG: server_info received: {data.keys()}")
            server_public_key_pem = data['public_key']
            self.server_public_key = server_public_key_pem
            if self.debug:
                print(f"🔧 DEBUG: server_public_key set, length: {len(server_public_key_pem)}")
            
            if self.debug:
                fingerprint = self.calculate_fingerprint(server_public_key_pem)
                print(f"🔑 Server public key received (fingerprint: {fingerprint})")
            
            # Verify server key using TOFU/pinning
            if self.debug:
                print(f"🔧 DEBUG: About to call verify_server_key()")
            if self.verify_server_key(server_public_key_pem):
                if self.debug:
                    print(f"🔧 DEBUG: verify_server_key() returned True")
                if self.debug:
                    print("🔒 Server key verification successful")
                # Now we can proceed with authentication
                if self.debug:
                    print(f"🔧 DEBUG: Sending client_ready event")
                self.sio.emit('client_ready', {'status': 'verified'})
            else:
                if self.debug:
                    print(f"🔧 DEBUG: verify_server_key() returned False")
                if self.debug:
                    print("❌ Server key verification failed")
                self.sio.disconnect()
            
            # Mark TOFU as completed (success or failure)
            self.tofu_completed = True
            if self.debug:
                print(f"🔧 DEBUG: tofu_completed set to True")
        
        @self.sio.on('connection_ack')
        def on_connection_ack(data):
            if self.debug:
                print(f"🔧 DEBUG: connection_ack received: {data}")
            if self.debug:
                print(f"📡 Server acknowledgment: {data['message']}")
            self.ready_for_auth = True
            if self.debug:
                print(f"🔧 DEBUG: ready_for_auth set to True")
            print("✅ Ready for authentication - you can now register or authenticate")
        
        @self.sio.on('disconnect')
        def on_disconnect():
            print("🔌 Disconnected from server")
            self.authenticated = False
            self.ready_for_auth = False
            self.tofu_completed = True  # Mark as completed even on disconnect
        
        @self.sio.on('registration_challenge')
        def on_registration_challenge(data):
            if self.debug:
                print(f"🔧 DEBUG: registration_challenge received")
            encrypted_challenge = data['encrypted_challenge']
            if self.debug:
                print(f"🔧 DEBUG: About to decrypt challenge")
            challenge = self.decrypt_challenge(encrypted_challenge)
            if self.debug:
                print(f"🔧 DEBUG: Challenge decrypted: {challenge[:20]}...")
                print(f"🔧 DEBUG: About to sign challenge")
            signature = self.sign_challenge(challenge)
            if self.debug:
                print(f"🔧 DEBUG: Challenge signed")
            self.sio.emit('register_verify', {
                'username': self.username,
                'signature': signature
            })
            if self.debug:
                print(f"🔧 DEBUG: register_verify event sent")
        
        @self.sio.on('registration_success')
        def on_registration_success(data):
            print("✅ Registration successful!")
        
        @self.sio.on('registration_failed')
        def on_registration_failed(data):
            print(f"❌ Registration failed: {data['error']}")
        
        @self.sio.on('authentication_challenge')
        def on_authentication_challenge(data):
            if self.debug:
                print(f"🔧 DEBUG: authentication_challenge received")
            encrypted_challenge = data['encrypted_challenge']
            if self.debug:
                print(f"🔧 DEBUG: About to decrypt challenge")
            challenge = self.decrypt_challenge(encrypted_challenge)
            if self.debug:
                print(f"🔧 DEBUG: Challenge decrypted: {challenge[:20]}...")
                print(f"🔧 DEBUG: About to sign challenge")
            signature = self.sign_challenge(challenge)
            if self.debug:
                print(f"🔧 DEBUG: Challenge signed")
            self.sio.emit('authenticate_verify', {
                'username': self.username,
                'signature': signature
            })
            if self.debug:
                print(f"🔧 DEBUG: authenticate_verify event sent")
        
        @self.sio.on('authentication_success')
        def on_authentication_success(data):
            print("✅ Authentication successful!")
            self.session_token = data['session_token']
            self.authenticated = True
        
        @self.sio.on('authentication_failed')
        def on_authentication_failed(data):
            print(f"❌ Authentication failed: {data['error']}")
        
        @self.sio.on('registration_check_result')
        def on_registration_check_result(data):
            username = data['username']
            is_registered = data['is_registered']
            if is_registered:
                print(f"✅ User '{username}' is registered on this server")
            else:
                print(f"❌ User '{username}' is not registered on this server")
        
        @self.sio.on('new_message')
        def on_new_message(data):
            username = data['username']
            message = data['message']
            timestamp = data.get('timestamp', '')
            if username != self.username:
                if self.debug:
                    print(f"📨 [{timestamp}] {username}: {message}")
                else:
                    print(f"{username}: {message}")
        
        @self.sio.on('user_joined')
        def on_user_joined(data):
            username = data['username']
            if username != self.username:
                if self.debug:
                    print(f"👋 User {username} joined the chat")
                else:
                    print(f"[{username} joined]")
        
        @self.sio.on('user_left')
        def on_user_left(data):
            username = data['username']
            if self.debug:
                print(f"👋 User {username} left the chat")
            else:
                print(f"[{username} left]")
        
        @self.sio.on('message_failed')
        def on_message_failed(data):
            print(f"❌ Message failed: {data['error']}")
        
        @self.sio.on('room_joined')
        def on_room_joined(data):
            if self.debug:
                print(f"🏠 Joined room: {data['room']}")
        
        @self.sio.on('room_left')
        def on_room_left(data):
            if self.debug:
                print(f"🏠 Left room: {data['room']}")
    
    def load_keys(self):
        """Load or generate client keys"""
        if self.debug:
            print(f"🔧 DEBUG: load_keys() called")
        try:
            if self.debug:
                print(f"🔧 DEBUG: Attempting to load existing keys")
            with open('private_key.pem', 'rb') as f:
                password = getpass.getpass("Enter password for private key: ")
                self.private_key = serialization.load_pem_private_key(
                    f.read(),
                    password=password.encode(),
                    backend=default_backend()
                )
            with open('public_key.pem', 'rb') as f:
                self.public_key_pem = f.read().decode()

            # Verify that the private key matches the public key
            derived_public_key = self.private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode()

            if derived_public_key != self.public_key_pem:
                print("❌ Key mismatch! The private key doesn't match the public key.")
                print("This might happen if you changed your keys or there's a corruption.")
                print("Please delete private_key.pem and public_key.pem and try again.")
                return False

            if self.debug:
                print("🔑 Keys loaded and verified successfully")
            return True

        except FileNotFoundError:
            if self.debug:
                print(f"🔧 DEBUG: Keys not found, will generate new key pair")
            print("Keys not found. Generating new key pair...")
            self.generate_keys()
            return True
        except Exception as e:
            print(f"❌ Error loading keys: {e}")
            return False
    
    def generate_keys(self):
        """Generate new RSA key pair"""
        if self.debug:
            print(f"🔧 DEBUG: generate_keys() called")
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        if self.debug:
            print(f"🔧 DEBUG: Private key generated")
        
        password = getpass.getpass("Enter password for private key: ")
        if self.debug:
            print(f"🔧 DEBUG: Password entered")
        
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode())
        )
        if self.debug:
            print(f"🔧 DEBUG: Private key serialized")
        
        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if self.debug:
            print(f"🔧 DEBUG: Public key serialized")
        
        with open('private_key.pem', 'wb') as f:
            f.write(private_pem)
        with open('public_key.pem', 'wb') as f:
            f.write(public_pem)
        if self.debug:
            print(f"🔧 DEBUG: Keys saved to files")
        
        self.private_key = private_key
        self.public_key_pem = public_pem.decode()
        if self.debug:
            print(f"🔧 DEBUG: Keys set in instance variables")
    
    def encrypt_with_server_key(self, data):
        """Encrypt data with server's verified public key"""
        if self.debug:
            print(f"🔧 DEBUG: encrypt_with_server_key called with data length: {len(data)}")
        
        if not self.server_public_key:
            if self.debug:
                print(f"🔧 DEBUG: server_public_key is None or empty")
            raise ValueError("Server public key not available")
        
        if self.debug:
            print(f"🔧 DEBUG: server_public_key length: {len(self.server_public_key)}")
            print(f"🔧 DEBUG: server_public_key starts with: {self.server_public_key[:50]}...")
        
        try:
            if self.debug:
                print(f"🔧 DEBUG: Loading server public key...")
            public_key = serialization.load_pem_public_key(self.server_public_key.encode(), backend=default_backend())
            if self.debug:
                print(f"🔧 DEBUG: Public key loaded successfully")
            
            if self.debug:
                print(f"🔧 DEBUG: Starting encryption...")
            encrypted = public_key.encrypt(
                data.encode(),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            if self.debug:
                print(f"🔧 DEBUG: Encryption completed, encrypted data length: {len(encrypted)}")
            
            result = base64.b64encode(encrypted).decode()
            if self.debug:
                print(f"🔧 DEBUG: Base64 encoding completed, result length: {len(result)}")
            return result
        except Exception as e:
            print(f"❌ Encryption failed: {e}")
            if self.debug:
                import traceback
                print(f"🔧 DEBUG: Full traceback:")
                traceback.print_exc()
            raise
    
    def decrypt_challenge(self, encrypted_challenge):
        """Decrypt challenge using client's private key"""
        try:
            encrypted_data = base64.b64decode(encrypted_challenge)
            decrypted = self.private_key.decrypt(
                encrypted_data,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            return decrypted.decode()
        except Exception as e:
            print(f"❌ Decryption failed: {e}")
            if self.debug:
                print(f"Encrypted data length: {len(encrypted_data) if 'encrypted_data' in locals() else 'unknown'}")
                print(f"Private key type: {type(self.private_key)}")
            raise
    
    def sign_challenge(self, challenge):
        """Sign challenge with private key"""
        signature = self.private_key.sign(
            challenge.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return base64.b64encode(signature).decode()
    
    def connect(self):
        """Connect to the server"""
        try:
            if self.debug:
                print(f"🔗 Attempting to connect to {self.server_url}")
            self.sio.connect(self.server_url)
            if self.debug:
                print("🔗 Successfully connected to server")
            return True
        except Exception as e:
            print(f"❌ Failed to connect: {e}")
            return False
    
    def disconnect(self):
        """Disconnect from the server"""
        self.sio.disconnect()
    
    def register(self, username):
        """Register with the server using TOFU authentication"""
        if self.debug:
            print(f"🔧 DEBUG: register called with username: {username}")
            print(f"🔧 DEBUG: ready_for_auth = {self.ready_for_auth}")
            print(f"🔧 DEBUG: server_public_key is set = {self.server_public_key is not None}")
        
        if not self.ready_for_auth:
            print("❌ Not ready for authentication. Please wait for server verification to complete.")
            return
            
        self.username = username
        if self.debug:
            print(f"🔧 DEBUG: About to call load_keys()")

        if not self.load_keys():
            print("❌ Failed to load/generate keys. Registration aborted.")
            return

        if self.debug:
            print(f"🔧 DEBUG: load_keys() completed successfully")
            print(f"🔧 DEBUG: public_key_pem length: {len(self.public_key_pem) if self.public_key_pem else 'None'}")

        try:
            # Send public key in plain text for registration
            # The server will send a challenge that we sign to prove ownership
            if self.debug:
                print(f"🔧 DEBUG: Sending register event with plain public key")
            self.sio.emit('register', {
                'username': username,
                'public_key': self.public_key_pem
            })
            if self.debug:
                print(f"🔧 DEBUG: Register event sent")
        except Exception as e:
            print(f"❌ Registration failed: {e}")
            if self.debug:
                import traceback
                print(f"🔧 DEBUG: Full traceback:")
                traceback.print_exc()
    
    def authenticate(self, username):
        """Authenticate with the server"""
        if self.debug:
            print(f"🔧 DEBUG: authenticate called with username: {username}")
        if not self.ready_for_auth:
            print("❌ Not ready for authentication. Please wait for server verification to complete.")
            return
            
        self.username = username
        if self.debug:
            print(f"🔧 DEBUG: About to call load_keys()")

        if not self.load_keys():
            print("❌ Failed to load keys. Authentication aborted.")
            return

        if self.debug:
            print(f"🔧 DEBUG: Sending authenticate event")
        self.sio.emit('authenticate', {
            'username': username
        })
        if self.debug:
            print(f"🔧 DEBUG: Authenticate event sent")
    
    def check_registration(self, username):
        """Check if a user is registered on the server"""
        if not self.ready_for_auth:
            print("❌ Not ready for authentication. Please wait for server verification to complete.")
            return
            
        self.sio.emit('check_registration', {
            'username': username
        })
    
    def calculate_fingerprint(self, public_key_pem):
        """Calculate SHA256 fingerprint of public key"""
        try:
            public_key = serialization.load_pem_public_key(public_key_pem.encode(), backend=default_backend())
            public_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            fingerprint = hashes.Hash(hashes.SHA256(), backend=default_backend())
            fingerprint.update(public_bytes)
            return base64.b64encode(fingerprint.finalize()).decode()[:16]  # First 16 chars of base64
        except Exception as e:
            return f"Error: {e}"
    
    def send_message(self, message):
        """Send a chat message"""
        if not self.authenticated:
            print("Not authenticated!")
            return
        
        self.sio.emit('send_message', {
            'message': message
        })
    
    def join_room(self, room):
        """Join a chat room"""
        self.sio.emit('join_room', {'room': room})
    
    def leave_room(self, room):
        """Leave a chat room"""
        self.sio.emit('leave_room', {'room': room})

def message_listener(client):
    """Listen for incoming messages in a separate thread"""
    while client.sio.connected:
        time.sleep(0.1)

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='TellChat Client')
    parser.add_argument('--debug', '-d', action='store_true', help='Enable debug mode to see connection details')
    parser.add_argument('--host', default='localhost', help='Server host (default: localhost)')
    parser.add_argument('--port', type=int, default=5000, help='Server port (default: 5000)')
    
    args = parser.parse_args()
    
    server_url = f"http://{args.host}:{args.port}"
    client = ChatClient(server_url=server_url, debug=args.debug)
    
    if not client.connect():
        return
    
    # Wait for TOFU verification to complete
    print("🔐 Performing server key verification...")
    if client.debug:
        print(f"🔧 DEBUG: Starting TOFU wait loop")
    timeout = 30  # 30 second timeout
    start_time = time.time()
    
    while not client.tofu_completed and client.sio.connected and (time.time() - start_time) < timeout:
        time.sleep(0.1)
        if time.time() - start_time > 5:  # Print status every 5 seconds
            if client.debug:
                print(f"🔧 DEBUG: Still waiting for TOFU... ({int(time.time() - start_time)}s)")
    
    if client.debug:
        print(f"🔧 DEBUG: TOFU wait loop ended")
        print(f"🔧 DEBUG: client.tofu_completed = {client.tofu_completed}")
        print(f"🔧 DEBUG: client.sio.connected = {client.sio.connected}")
        print(f"🔧 DEBUG: client.ready_for_auth = {client.ready_for_auth}")
    
    if not client.sio.connected:
        print("❌ Connection lost during verification")
        return
    
    if not client.tofu_completed:
        print("❌ Server key verification timed out")
        client.disconnect()
        return
    
    if not client.ready_for_auth:
        print("❌ Server key verification failed - cannot proceed with authentication")
        print("Please check your connection and try again")
        client.disconnect()
        return
    
    if not client.debug:
        print("💬 TellChat Client (Normal Mode)")
        print("Commands:")
        print("  /register <username>")
        print("  /auth <username>")
        print("  /check <username> - check if user is registered")
        print("  /status - show current status")
        print("  /join <room>")
        print("  /leave <room>")
        print("  /debug - toggle debug mode")
        print("  <message> - send message")
        print("  /quit - exit")
    else:
        print("🔧 TellChat Client (Debug Mode)")
        print("Showing all connection details, pings, and debug info")
        print("Commands:")
        print("  /register <username>")
        print("  /auth <username>")
        print("  /check <username> - check if user is registered")
        print("  /status - show current status")
        print("  /join <room>")
        print("  /leave <room>")
        print("  /debug - toggle debug mode")
        print("  <message> - send message")
        print("  /quit - exit")
    
    # Start message listener thread
    listener_thread = threading.Thread(target=message_listener, args=(client,))
    listener_thread.daemon = True
    listener_thread.start()
    
    try:
        while client.sio.connected:
            try:
                command = input().strip()
                
                if not command:
                    continue
                
                if command.startswith('/register '):
                    if client.debug:
                        print(f"🔧 DEBUG: Processing /register command")
                    username = command.split(' ', 1)[1]
                    if client.debug:
                        print(f"🔧 DEBUG: Extracted username: {username}")
                    client.register(username)
                elif command.startswith('/auth '):
                    if client.debug:
                        print(f"🔧 DEBUG: Processing /auth command")
                    username = command.split(' ', 1)[1]
                    if client.debug:
                        print(f"🔧 DEBUG: Extracted username: {username}")
                    client.authenticate(username)
                elif command.startswith('/check '):
                    username = command.split(' ', 1)[1]
                    client.check_registration(username)
                elif command.startswith('/join '):
                    room = command.split(' ', 1)[1]
                    client.join_room(room)
                elif command.startswith('/leave '):
                    room = command.split(' ', 1)[1]
                    client.leave_room(room)
                elif command == '/status':
                    if hasattr(client, 'username') and client.username:
                        print(f"👤 Username: {client.username}")
                        print(f"🔒 Authenticated: {client.authenticated}")
                        print(f"🔗 Connected: {client.sio.connected}")
                        print(f"✅ Ready for Auth: {client.ready_for_auth}")
                        print(f"🔐 TOFU Completed: {client.tofu_completed}")
                        if hasattr(client, 'server_public_key') and client.server_public_key:
                            fingerprint = client.calculate_fingerprint(client.server_public_key)
                            print(f"🏠 Server: {client.server_host} ({fingerprint})")
                        else:
                            print("🏠 Server: Not connected")
                    else:
                        print("👤 Not logged in")
                        print(f"🔗 Connected: {client.sio.connected}")
                        print(f"✅ Ready for Auth: {client.ready_for_auth}")
                        print(f"🔐 TOFU Completed: {client.tofu_completed}")
                elif command == '/debug':
                    client.debug = not client.debug
                    if client.debug:
                        print("🔧 Debug mode enabled")
                        # Enable logging
                        logging.getLogger().setLevel(logging.DEBUG)
                    else:
                        print("💬 Debug mode disabled")
                        # Disable logging
                        logging.getLogger().setLevel(logging.WARNING)
                elif command == '/quit':
                    break
                else:
                    # Send as message
                    client.send_message(command)
            except KeyboardInterrupt:
                break
            except Exception as e:
                if client.debug:
                    print(f"🔧 Error: {e}")
                else:
                    print(f"❌ Error: {e}")
    finally:
        client.disconnect()

if __name__ == "__main__":
    main()
