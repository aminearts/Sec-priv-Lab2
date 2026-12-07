import base64
import json
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PASSPHRASE = b"test-passphrase"
DOCUMENT_FILE = "medical_report.txt"
PACKAGE_FILE = "medical_package.json"

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text)


def generate_key_pair():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def save_private_key(key, filename):
    with open(filename, "wb") as file:
        file.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(PASSPHRASE),
        ))


def save_public_key(key, filename):
    with open(filename, "wb") as file:
        file.write(key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))


def receive_package(package, bob_private, alice_public, label=""):
    print(f"--- Recipient side: Dr. Bob {label}---")
    try:
        aes_key = bob_private.decrypt(unb64(package["wrapped_key"]), OAEP)
        print("AES key recovered successfully.")
        document = AESGCM(aes_key).decrypt(
            unb64(package["nonce"]), unb64(package["ciphertext"]), None
        )
        print("Document decrypted successfully.")
    except (InvalidTag, ValueError):
        print("Decryption FAILED: the encrypted payload was modified or the key is wrong.")
        return None
    try:
        alice_public.verify(unb64(package["signature"]), document, PSS, hashes.SHA256())
        print("Signature verification: VALID")
        print("The document is authentic and has not been modified.")
    except InvalidSignature:
        print("Signature verification: INVALID")
    return document


def main():
    alice_private = generate_key_pair()
    bob_private = generate_key_pair()
    alice_public = alice_private.public_key()
    bob_public = bob_private.public_key()
    save_private_key(alice_private, "alice_private.pem")
    save_private_key(bob_private, "bob_private.pem")
    save_public_key(alice_public, "alice_public.pem")
    save_public_key(bob_public, "bob_public.pem")
    print("[1] Key pairs generated successfully.")

    if not os.path.exists(DOCUMENT_FILE):
        with open(DOCUMENT_FILE, "w") as file:
            file.write("FICTITIOUS REPORT. Patient: John Doe (synthetic). Glucose: 5.4 mmol/L.")
    with open(DOCUMENT_FILE, "rb") as file:
        document = file.read()
    print("[2] Original medical document loaded.")

    signature = alice_private.sign(document, PSS, hashes.SHA256())
    print("[3] Digital signature created by Dr. Alice.")

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, document, None)
    print("[4] Document encrypted with AES-256-GCM.")

    wrapped_key = bob_public.encrypt(aes_key, OAEP)
    print("[5] AES key encrypted with Dr. Bob's RSA public key.")

    package = {
        "ciphertext": b64(ciphertext),
        "nonce": b64(nonce),
        "wrapped_key": b64(wrapped_key),
        "signature": b64(signature),
    }
    with open(PACKAGE_FILE, "w") as file:
        json.dump(package, file, indent=2)
    print(f"[6] Secure package saved: {PACKAGE_FILE}")

    with open(PACKAGE_FILE) as file:
        loaded = json.load(file)
    receive_package(loaded, bob_private, alice_public)

    print("\n=== Tampering test 1: modified encrypted payload ===")
    tampered = dict(loaded)
    data = bytearray(unb64(tampered["ciphertext"]))
    data[0] ^= 1
    tampered["ciphertext"] = b64(bytes(data))
    receive_package(tampered, bob_private, alice_public, "(tampered payload) ")

    print("\n=== Tampering test 2: modified recovered document ===")
    forged = document.replace(b"5.4", b"9.9")
    try:
        alice_public.verify(signature, forged, PSS, hashes.SHA256())
        print("Signature verification: VALID")
    except InvalidSignature:
        print("Signature verification: INVALID (document was modified)")


if __name__ == "__main__":
    main()
