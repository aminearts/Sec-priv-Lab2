import getpass
import hashlib
import hmac
import json
import os
import secrets

PASSWORD_FILE = "passwords.json"
MANIFEST_FILE = "manifest.json"
ITERATIONS = 600_000


def derive_hash(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)


def register_password():
    password = getpass.getpass("New password: ")
    salt = secrets.token_bytes(16)
    record = {
        "salt": salt.hex(),
        "hash": derive_hash(password, salt, ITERATIONS).hex(),
        "iterations": ITERATIONS,
    }
    with open(PASSWORD_FILE, "w") as file:
        json.dump(record, file, indent=2)
    print("Password registered.")


def verify_password():
    if not os.path.exists(PASSWORD_FILE):
        print("No password record found.")
        return
    with open(PASSWORD_FILE) as file:
        record = json.load(file)
    password = getpass.getpass("Password: ")
    derived = derive_hash(password, bytes.fromhex(record["salt"]), record["iterations"])
    if hmac.compare_digest(derived, bytes.fromhex(record["hash"])):
        print("Password VALID")
    else:
        print("Password INVALID")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest():
    if os.path.exists(MANIFEST_FILE):
        with open(MANIFEST_FILE) as file:
            return json.load(file)
    return {}


def calculate_file_hash():
    path = input("File path: ").strip()
    if not os.path.isfile(path):
        print("File not found.")
        return
    manifest = load_manifest()
    manifest[path] = {"filename": os.path.basename(path), "sha256": sha256_file(path)}
    with open(MANIFEST_FILE, "w") as file:
        json.dump(manifest, file, indent=2)
    print("Reference digest saved:", manifest[path]["sha256"])


def verify_file_integrity():
    path = input("File path: ").strip()
    if not os.path.isfile(path):
        print("File not found.")
        return
    manifest = load_manifest()
    if path not in manifest:
        print("No reference digest saved for this file.")
        return
    if hmac.compare_digest(sha256_file(path), manifest[path]["sha256"]):
        print("File UNCHANGED")
    else:
        print("File MODIFIED")


def avalanche_effect():
    first = input("Message 1: ").encode()
    second = input("Message 2 (differs by one character): ").encode()
    digest1 = hashlib.sha256(first).digest()
    digest2 = hashlib.sha256(second).digest()
    print(digest1.hex())
    print(digest2.hex())
    different = bin(int.from_bytes(digest1, "big") ^ int.from_bytes(digest2, "big")).count("1")
    print(f"Different bits: {different}/256 ({different / 256 * 100:.1f}%)")


def main():
    actions = {
        "1": register_password,
        "2": verify_password,
        "3": calculate_file_hash,
        "4": verify_file_integrity,
        "5": avalanche_effect,
    }
    while True:
        print("\n1 Register a password")
        print("2 Verify a password")
        print("3 Calculate file hash")
        print("4 Verify file integrity")
        print("5 Demonstrate the avalanche effect")
        print("0 Exit")
        choice = input("> ").strip()
        if choice == "0":
            break
        action = actions.get(choice)
        if action is None:
            print("Invalid choice.")
        else:
            action()


if __name__ == "__main__":
    main()
