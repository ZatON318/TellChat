from flask import Flask, request, jsonify
from flask_socketio import SocketIO, emit, join_room, leave_room, disconnect
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import json
import os
import secrets
import base64

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*", logger=True, engineio_logger=True)

# Store connected clients and their authentication status
connected_clients = {}  # sid -> {'username': str, 'authenticated': bool}

# Load server keys
def load_server_keys():
    with open('server_private_key.pem', 'rb') as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )
    with open('server_public_key.pem', 'rb') as f:
        public_key = serialization.load_pem_public_key(
            f.read(),
            backend=default_backend()
        )
    return private_key, public_key

server_private_key, server_public_key = load_server_keys()

# Load users database
def load_users():
    if os.path.exists('data/users.json'):
        with open('data/users.json', 'r') as f:
            return json.load(f)
    return {}

def save_users(users):
    with open('data/users.json', 'w') as f:
        json.dump(users, f, indent=2)

# Helper functions
def encrypt_with_public_key(public_key_pem, data):
    public_key = serialization.load_pem_public_key(public_key_pem.encode(), backend=default_backend())
    encrypted = public_key.encrypt(
        data.encode(),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(encrypted).decode()

def decrypt_with_private_key(private_key, encrypted_data):
    decrypted = private_key.decrypt(
        base64.b64decode(encrypted_data),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return decrypted.decode()

def sign_challenge(private_key, challenge):
    signature = private_key.sign(
        challenge.encode(),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return base64.b64encode(signature).decode()

def verify_signature(public_key_pem, challenge, signature):
    public_key = serialization.load_pem_public_key(public_key_pem.encode(), backend=default_backend())
    try:
        public_key.verify(
            base64.b64decode(signature),
            challenge.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except:
        return False

@app.route('/server_public_key', methods=['GET'])
def get_server_public_key():
    """Send server's public key to client"""
    with open('server_public_key.pem', 'r') as f:
        public_key_pem = f.read()
    return jsonify({'public_key': public_key_pem})

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print(f"Client connected: {request.sid}")
    connected_clients[request.sid] = {'username': None, 'authenticated': False}
    
    # Send server public key for TOFU verification
    with open('server_public_key.pem', 'r') as f:
        server_public_key_pem = f.read()
    
    emit('server_info', {
        'public_key': server_public_key_pem,
        'server_name': 'TellChat Server',
        'protocol_version': '1.0'
    })

@socketio.on('client_ready')
def handle_client_ready(data):
    """Handle client ready after server key verification"""
    if data.get('status') == 'verified':
        print(f"Client {request.sid} ready for authentication")
        emit('connection_ack', {'message': 'Ready for authentication'})
    else:
        print(f"Client {request.sid} verification failed")
        disconnect()

@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    if request.sid in connected_clients:
        username = connected_clients[request.sid]['username']
        if username:
            print(f"User {username} disconnected")
            # Notify other clients
            emit('user_left', {'username': username}, broadcast=True, skip_sid=request.sid)
        del connected_clients[request.sid]

@socketio.on('register')
def handle_register(data):
    """Handle user registration via WebSocket with TOFU"""
    username = data.get('username')
    public_key_pem = data.get('public_key')
    
    if not username or not public_key_pem:
        emit('registration_failed', {'error': 'Username and public key required'})
        return
    
    users = load_users()
    if username in users:
        emit('registration_failed', {'error': 'User already exists'})
        return
    
    try:
        # Store the public key and generate a challenge
        challenge = secrets.token_hex(32)
        
        # Encrypt challenge with user's public key
        encrypted_challenge = encrypt_with_public_key(public_key_pem, challenge)
        
        # Store temporary registration data
        users[username] = {
            'public_key': public_key_pem,
            'challenge': challenge,
            'status': 'pending'
        }
        save_users(users)
        
        emit('registration_challenge', {
            'message': 'Registration initiated - please sign the challenge',
            'encrypted_challenge': encrypted_challenge
        })
    except Exception as e:
        emit('registration_failed', {'error': f'Registration setup failed: {str(e)}'})

@socketio.on('register_verify')
def handle_register_verify(data):
    """Verify registration signature via WebSocket"""
    username = data.get('username')
    signature = data.get('signature')
    
    users = load_users()
    if username not in users or users[username]['status'] != 'pending':
        emit('registration_failed', {'error': 'Invalid registration'})
        return
    
    challenge = users[username]['challenge']
    public_key_pem = users[username]['public_key']
    
    if verify_signature(public_key_pem, challenge, signature):
        users[username]['status'] = 'registered'
        save_users(users)
        emit('registration_success', {'message': 'Registration successful'})
    else:
        emit('registration_failed', {'error': 'Signature verification failed'})

@socketio.on('authenticate')
def handle_authenticate(data):
    """Handle user authentication via WebSocket"""
    username = data.get('username')
    
    users = load_users()
    if username not in users or users[username]['status'] != 'registered':
        emit('authentication_failed', {'error': 'User not found or not registered'})
        return
    
    # Generate challenge
    challenge = secrets.token_hex(32)
    
    # Encrypt challenge with user's public key
    encrypted_challenge = encrypt_with_public_key(users[username]['public_key'], challenge)
    
    # Store challenge for verification
    users[username]['auth_challenge'] = challenge
    save_users(users)
    
    emit('authentication_challenge', {
        'message': 'Authentication challenge sent - please sign it',
        'encrypted_challenge': encrypted_challenge
    })

@socketio.on('check_registration')
def handle_check_registration(data):
    """Check if a user is registered"""
    username = data.get('username')
    
    if not username:
        emit('registration_check_result', {
            'username': username,
            'is_registered': False,
            'error': 'Username required'
        })
        return
    
    users = load_users()
    is_registered = username in users and users[username]['status'] == 'registered'
    
    emit('registration_check_result', {
        'username': username,
        'is_registered': is_registered
    })

@socketio.on('authenticate_verify')
def handle_authenticate_verify(data):
    """Verify authentication signature via WebSocket"""
    username = data.get('username')
    signature = data.get('signature')
    
    users = load_users()
    if username not in users or 'auth_challenge' not in users[username]:
        emit('authentication_failed', {'error': 'Invalid authentication'})
        return
    
    challenge = users[username]['auth_challenge']
    public_key_pem = users[username]['public_key']
    
    if verify_signature(public_key_pem, challenge, signature):
        # Generate session key
        session_key = Fernet.generate_key()
        session_token = base64.b64encode(session_key).decode()
        
        # Update client status
        connected_clients[request.sid] = {
            'username': username,
            'authenticated': True,
            'session_token': session_token
        }
        
        # Clean up
        del users[username]['auth_challenge']
        save_users(users)
        
        emit('authentication_success', {
            'message': 'Authentication successful',
            'session_token': session_token
        })
        
        # Notify other clients
        emit('user_joined', {'username': username}, broadcast=True, skip_sid=request.sid)
    else:
        emit('authentication_failed', {'error': 'Signature verification failed'})

@socketio.on('send_message')
def handle_message(data):
    """Handle chat messages"""
    if request.sid not in connected_clients or not connected_clients[request.sid]['authenticated']:
        emit('message_failed', {'error': 'Not authenticated'})
        return
    
    username = connected_clients[request.sid]['username']
    message = data.get('message')
    
    if not message:
        emit('message_failed', {'error': 'Message cannot be empty'})
        return
    
    # Broadcast message to all connected clients
    emit('new_message', {
        'username': username,
        'message': message,
        'timestamp': secrets.token_hex(8)  # Simple timestamp
    }, broadcast=True)

@socketio.on('join_room')
def handle_join_room(data):
    """Handle joining a chat room"""
    room = data.get('room')
    if room:
        join_room(room)
        emit('room_joined', {'room': room})

@socketio.on('leave_room')
def handle_leave_room(data):
    """Handle leaving a chat room"""
    room = data.get('room')
    if room:
        leave_room(room)
        emit('room_left', {'room': room})

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)
