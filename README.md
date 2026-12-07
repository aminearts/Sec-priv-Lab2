# Security and Privacy - Lab 2

Sétif 1 University, Faculty of Sciences, Department of Computer Science
Module: Security and Privacy, Specialty: Medicine - Big Data

This repository contains our solutions for Exercise 05 and Exercise 06 of Lab 2. (authors mentionned at the end)

## Files

| File | Description |
|---|---|
| `exercise5.py` | Secure Password and File Integrity Manager |
| `exercise6.py` | Secure Medical Document Exchange |

## Exercise 05: Secure Password and File Integrity Manager

A menu-driven program that stores passwords safely and checks whether files have been modified.

**Features**
1. **Register a password:** generates a random salt, derives a hash with PBKDF2-HMAC-SHA256 (600,000 iterations), and saves only the salt, hash and iteration count in `password.json`. The password itself is never saved.
2. **Verify a password:** recomputes the hash with the saved salt and compares it with the stored hash using `hmac.compare_digest()`.
3. **Calculate file hash:** computes the SHA-256 digest of a file (read in chunks) and saves it in `manifest.json`.
4. **Verify file integrity:** recomputes the digest and reports whether the file is unchanged or modified.
5. **Avalanche effect:** hashes two messages that differ by one character and shows how many of the 256 bits differ.
0. **Exit**

The program also handles invalid menu choices, missing files, and missing password records.

**Libraries:** Python standard library only (`hashlib`, `secrets`, `hmac`, `json`, `os`, `getpass`).

**Run**
```
python exercise5.py
```

## Exercise 06: Secure Medical Document Exchange

A simulation of Dr. Alice sending a confidential medical document to Dr. Bob. It protects confidentiality, integrity and sender authentication.

**Workflow**
1. Generate an RSA key pair for Alice and one for Bob.
2. Load a fictitious medical document (`medical_report.txt`).
3. Alice signs the original document with RSA-PSS and SHA-256.
4. The document is encrypted with AES-256-GCM using a fresh random key and a 96-bit nonce.
5. The AES key is encrypted with Bob's public key using RSA-OAEP with SHA-256.
6. The ciphertext, nonce, wrapped key and signature are saved in `medical_package.json`.
7. Bob unwraps the AES key with his private key, decrypts the document, and verifies Alice's signature.
8. Tampering tests: changing one byte of the encrypted data makes decryption fail, and changing the document makes the signature invalid.

**Requirements**
```
python -m pip install cryptography
```

**Run**
```
python exercise6.py
```

Running it creates the key files (`.pem`), `medical_report.txt` and `medical_package.json` in the same folder.

## Security notes

- Only test passwords and fictitious data are used. No real passwords or patient data.
- Private keys are saved with a test password, which is only acceptable in this classroom setting.
- The prototype is not ready for a real hospital. It has no certificates (PKI) to prove whose public key it is, no protection against replaying an old package, no access control or logging, and private keys are stored as plain files.

## Authors
| family name | first name |
|---|---|
|BOUKELKOUL| Mohamed Amine|
|SBAI| Hacen|

