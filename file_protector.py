import base64
import hashlib
import os


def derive_key(password: str, salt: bytes, length: int) -> bytes:
    """Derive a repeatable key stream from a password and salt using PBKDF2."""
    seed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    key_stream = bytearray()
    counter = 0
    while len(key_stream) < length:
        block = hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        key_stream.extend(block)
        counter += 1
    return bytes(key_stream[:length])


def protect_file(file_path: str, password: str) -> str:
    """Encrypt/obfuscate file content using a password and save as a .protected file."""
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    with open(file_path, "rb") as f:
        plaintext = f.read()

    salt = os.urandom(16)
    key = derive_key(password, salt, len(plaintext))
    encrypted_bytes = bytes(b ^ k for b, k in zip(plaintext, key))

    # Store a verification hash + salt + encrypted payload
    verifier = hashlib.sha256(password.encode("utf-8") + salt).digest()
    protected_payload = base64.b64encode(salt + verifier + encrypted_bytes)

    protected_path = f"{file_path}.protected"
    with open(protected_path, "wb") as f:
        f.write(protected_payload)

    return protected_path


def restore_file(protected_path: str, password: str) -> str:
    """Verify the password and restore a .protected file back to its original format."""
    if not os.path.isfile(protected_path):
        raise FileNotFoundError(f"Protected file not found: {protected_path}")

    with open(protected_path, "rb") as f:
        raw_payload = base64.b64decode(f.read())

    salt = raw_payload[:16]
    stored_verifier = raw_payload[16:48]
    encrypted_bytes = raw_payload[48:]

    expected_verifier = hashlib.sha256(password.encode("utf-8") + salt).digest()
    if stored_verifier != expected_verifier:
        raise ValueError("Access Denied: Incorrect password.")

    key = derive_key(password, salt, len(encrypted_bytes))
    restored_bytes = bytes(b ^ k for b, k in zip(encrypted_bytes, key))

    if protected_path.endswith(".protected"):
        restored_path = protected_path[: -len(".protected")]
        base, ext = os.path.splitext(restored_path)
        restored_path = f"{base}_restored{ext}"
    else:
        restored_path = f"{protected_path}_restored"

    with open(restored_path, "wb") as f:
        f.write(restored_bytes)

    return restored_path


def main():
    print("=== File Protection Utility ===")
    print("1. Protect (Lock) a File")
    print("2. Restore (Unlock) a File")
    choice = input("\nSelect an option (1 or 2): ").strip()

    if choice not in {"1", "2"}:
        print("Invalid choice. Please enter 1 or 2.")
        return

    file_path = input("Enter the file path: ").strip().strip('"')
    password = input("Enter protection password: ").strip()

    if not password:
        print("Error: Password cannot be empty.")
        return

    try:
        if choice == "1":
            output = protect_file(file_path, password)
            print(f"\nSuccess! Protected file created at: {output}")
        else:
            output = restore_file(file_path, password)
            print(f"\nSuccess! Original file restored at: {output}")
    except Exception as e:
        print(f"\nError: {e}")


if __name__ == "__main__":
    main()
