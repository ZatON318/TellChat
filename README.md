# TellChat - Secure Real-time Chat with TOFU Authentication

This workspace implements a secure real-time chat server using **Trust-on-First-Use (TOFU)** authentication with RSA key pinning for user-hosted servers.

## Features

- **WebSocket Communication**: Real-time bidirectional messaging
- **TOFU Authentication**: Trust-on-First-Use with server key pinning
- **RSA Key Pair Authentication**: Users generate their own RSA key pairs locally
- **Password-Protected Private Keys**: Private keys are encrypted with user-provided passwords
- **Server Key Pinning**: Prevents MitM attacks by pinning server public keys
- **Fingerprint Verification**: Cryptographic fingerprints for out-of-band verification
- **Real-time Chat**: Instant message delivery to all connected clients
- **Room Support**: Join and leave chat rooms
- **User Presence**: See when users join and leave

## Trust-on-First-Use (TOFU) Security Model

Unlike traditional certificate authorities, TellChat uses a **decentralized trust model**:

### Key Concepts

- **Server Key Pinning**: Each server has its own pinned public key
- **Fingerprint Verification**: Users verify server fingerprints through trusted channels
- **MitM Protection**: Detects server key changes (potential attacks)
- **Decentralized Trust**: Each server owner acts as their own authority

### First Connection Process

1. **Server Sends Public Key**: Server provides its public key and fingerprint
2. **Fingerprint Display**: Client shows fingerprint for verification
3. **Out-of-Band Verification**: User verifies fingerprint with server owner
4. **Key Pinning**: Client pins the server key for future connections
5. **MitM Detection**: Future connections verify against pinned key

1. **Install Dependencies**:
   ```bash
   pip install cryptography requests flask flask-socketio python-socketio
   ```

2. **Generate Server Keys**:
   ```bash
   python server_keygen.py
   ```

3. **Start the Server**:
   ```bash
   python server/server.py
   ```
   The server will run on `http://localhost:5000`

## Usage

### Client Setup

1. **Generate Client Keys** (first time only):
   ```bash
   python keygen.py
   ```
   This creates `private_key.pem` and `public_key.pem`

2. **Run the Client**:
   ```bash
   # Normal mode (clean interface)
   python client/client.py
   
   # Debug mode (shows connection details, pings, etc.)
   python client/client.py --debug
   
   # Connect to different server
   python client/client.py --host your-server.com --port 8080 --debug
   ```

### First-Time Connection (TOFU Process)

When connecting to a new server for the first time:

1. **Server Fingerprint Display**:
   ```
   🔐 FIRST TIME CONNECTION - SECURITY VERIFICATION REQUIRED
   Server: your-server.com
   Public Key Fingerprint: A1B2C3D4E5F67890
   ```

2. **Out-of-Band Verification**:
   - Contact the server owner through a trusted channel
   - Verify the fingerprint matches what they provide
   - Accept or reject the connection

3. **Key Pinning**:
   - If accepted, the server key is pinned
   - Future connections to this server are automatically verified

### Authentication Flow

1. **Registration** (for new users):
   ```
   /register <username>
   ```
   The client will generate keys if needed, then complete the registration process with the server.

2. **Authentication** (for existing users):
   ```
   /auth <username>
   ```
   The server sends an encrypted challenge, client signs it, server verifies.

3. **Chat**:
   Simply type your message and press Enter to send to all connected users.

### Commands

- `/register <username>` - Register a new user
- `/auth <username>` - Authenticate as existing user
- `/join <room>` - Join a chat room
- `/leave <room>` - Leave a chat room
- `/debug` - Toggle debug mode (shows/hides connection details)
- `<message>` - Send a chat message
- `/quit` - Exit the client

### Debug Mode

The client supports two modes:

**Normal Mode** (default):
- Shows only chat messages and essential notifications
- Clean, user-friendly interface
- Hides technical connection details

**Debug Mode** (`--debug` flag or `/debug` command):
- Shows all WebSocket connection details
- Displays ping/pong packets
- Shows authentication handshakes
- Displays room join/leave events
- Shows timestamps and technical metadata
- Useful for troubleshooting connection issues

## Security Architecture

### Server Key Management

Each server maintains its own RSA key pair:
- `server_private_key.pem` - Server's private key (keep secure!)
- `server_public_key.pem` - Server's public key (shared with clients)

### Client Key Pinning

Clients store pinned server keys in:
- `pinned_keys_<server_host>.json` - Contains pinned public keys and fingerprints

### MitM Attack Prevention

- **Key Change Detection**: Warns if server key changes unexpectedly
- **Fingerprint Verification**: Users must verify fingerprints out-of-band
- **Pinned Keys**: Future connections must use the same pinned key

## Security Features Implemented

✅ **RSA Key Pair Generation** with password-protected private keys  
✅ **Server Certificate Distribution** (public key)  
✅ **Client Public Key Submission** to server  
✅ **Challenge-Response Authentication** for registration  
✅ **Digital Signature Verification** for reauthentication  
✅ **Real-time WebSocket Communication**  
✅ **Session Management** with authenticated connections  

## Architecture

### Server (`server/server.py`)
- **Flask-SocketIO Server**: Handles WebSocket connections and events
- **Authentication Events**: `register`, `authenticate`, `register_verify`, `authenticate_verify`
- **Chat Events**: `send_message`, `join_room`, `leave_room`
- **Real-time Broadcasting**: Messages are instantly delivered to all connected clients
- **Connection Management**: Tracks connected clients and their authentication status

### Client (`client/client.py`)
- **SocketIO Client**: Connects to server via WebSocket
- **Event Handlers**: Processes authentication responses and incoming messages
- **Command Parser**: Handles user commands for registration, authentication, and chat
- **Real-time Listener**: Continuously listens for incoming messages in background thread

## Security Notes

- **Private keys are stored locally and protected by password**
- **All authentication uses RSA cryptography**
- **WebSocket connections are established after server key verification**
- **Messages are broadcast in real-time to all authenticated clients**
- **Server key changes are detected and require re-verification**

### For Production Use

- **Publish Server Fingerprints**: Server owners should publish their fingerprints on trusted platforms
- **Secure Key Storage**: Protect server private keys appropriately
- **Regular Key Rotation**: Have a process for rotating server keys with user notification
- **TLS/WebSocket Secure**: Consider using WSS (WebSocket Secure) for encrypted transport
- **Rate Limiting**: Implement rate limiting to prevent abuse

## File Structure

- `server/server.py` - WebSocket chat server with TOFU authentication
- `client/client.py` - WebSocket client with server key pinning
- `keygen.py` - Utility to generate RSA key pairs
- `server_keygen.py` - Generates server's RSA key pair
- `debug_examples.py` - Examples of running client in different modes
- `data/users.json` - Stores user public keys and registration status
- `server_private_key.pem` / `server_public_key.pem` - Server's RSA keys
- `private_key.pem` / `public_key.pem` - Client's RSA keys (generated locally)
- `pinned_keys_<server>.json` - Pinned server public keys (created per server)
- `tofu_demo.py` - Interactive demonstration of the TOFU process

## Example Usage

### First Time Setup

1. **Start Server**:
   ```bash
   python server/server.py
   ```

2. **Connect Client** (first time):
   ```bash
   python client/client.py
   ```
   
   You'll see:
   ```
   🔐 FIRST TIME CONNECTION - SECURITY VERIFICATION REQUIRED
   Server: localhost
   Public Key Fingerprint: A1B2C3D4E5F67890
   
   ⚠️  SECURITY WARNING:
   This is your first time connecting to this server...
   ```

3. **Verify Fingerprint**:
   - Check the fingerprint shown
   - Accept it (for local testing)
   - Key gets pinned for future connections

4. **Register & Chat**:
   ```
   /register alice
   /register bob
   /auth alice
   /auth bob
   Hello everyone!
   ```

### Connecting to Different Servers

```bash
# Connect to a different server
python client/client.py --host chat.example.com --port 8080

# Each server will have its own pinned key file
# pinned_keys_chat.example.com.json
# pinned_keys_localhost.json
```
