from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import os

def generate_server_keys():
    """Generate RSA key pair for the server"""
    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Serialize private key (no password for server, or add one)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    # Serialize public key
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    return private_pem, public_pem

if __name__ == "__main__":
    private_pem, public_pem = generate_server_keys()
    
    # Save to files
    with open('server_private_key.pem', 'wb') as f:
        f.write(private_pem)
    
    with open('server_public_key.pem', 'wb') as f:
        f.write(public_pem)
    
    print("Server RSA key pair generated successfully!")
    print("Private key saved as 'server_private_key.pem'")
    print("Public key saved as 'server_public_key.pem'")
