#!/usr/bin/env python3
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime
from pathlib import Path

STORAGE_FILE = Path.home() / ".secrets_store.json"
LOG_FILE = Path.home() / ".secrets_audit.log"
TEMP_FILE = Path.home() / ".temp_secrets.enc"
SALT_SIZE = 16
KEY_SIZE = 32
IV_SIZE = 16
TAG_SIZE = 16
ITERATIONS = 100000


def derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS,
        dklen=KEY_SIZE
    )


def xor_encrypt(data: bytes, key: bytes) -> tuple:
    iv = os.urandom(IV_SIZE)
    keystream = b""
    counter = 0
    while len(keystream) < len(data):
        counter_bytes = counter.to_bytes(16, "big")
        block = hmac.new(key, iv + counter_bytes, hashlib.sha256).digest()
        keystream += block
        counter += 1
    keystream = keystream[:len(data)]
    ciphertext = bytes(a ^ b for a, b in zip(data, keystream))
    tag = hmac.new(key, iv + ciphertext, hashlib.sha256).digest()
    return iv, ciphertext, tag


def xor_decrypt(iv: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
    expected_tag = hmac.new(key, iv + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Authentication failed: invalid key or tampered data")
    keystream = b""
    counter = 0
    while len(keystream) < len(ciphertext):
        counter_bytes = counter.to_bytes(16, "big")
        block = hmac.new(key, iv + counter_bytes, hashlib.sha256).digest()
        keystream += block
        counter += 1
    keystream = keystream[:len(ciphertext)]
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream))
    return plaintext


def encrypt_secret(plaintext: str, key: bytes) -> str:
    iv, ciphertext, tag = xor_encrypt(plaintext.encode("utf-8"), key)
    combined = iv + ciphertext + tag
    return base64.b64encode(combined).decode("ascii")


def decrypt_secret(encrypted: str, key: bytes) -> str:
    combined = base64.b64decode(encrypted)
    iv = combined[:IV_SIZE]
    tag = combined[-TAG_SIZE:]
    ciphertext = combined[IV_SIZE:-TAG_SIZE]
    plaintext = xor_decrypt(iv, ciphertext, tag, key)
    return plaintext.decode("utf-8")


def log_operation(operation: str, path: str):
    timestamp = datetime.now().isoformat()
    log_entry = f"{timestamp} | {operation:8} | {path}\n"
    with open(LOG_FILE, "a") as f:
        f.write(log_entry)


def load_store():
    if not STORAGE_FILE.exists():
        return None
    with open(STORAGE_FILE, "r") as f:
        return json.load(f)


def save_store(store):
    with open(STORAGE_FILE, "w") as f:
        json.dump(store, f, indent=2)


def cmd_init(args):
    if STORAGE_FILE.exists():
        print("Error: Store already initialized. Use rotate to change master password.")
        sys.exit(1)
    
    password = getpass.getpass("Enter master password: ")
    password_confirm = getpass.getpass("Confirm master password: ")
    
    if password != password_confirm:
        print("Error: Passwords do not match")
        sys.exit(1)
    
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    verification = encrypt_secret("VERIFICATION", key)
    
    store = {
        "salt": base64.b64encode(salt).decode("ascii"),
        "verification": verification,
        "secrets": {}
    }
    
    save_store(store)
    log_operation("INIT", "root")
    print("Secrets store initialized successfully!")


def get_master_key(store):
    salt = base64.b64decode(store["salt"])
    password = getpass.getpass("Enter master password: ")
    key = derive_key(password, salt)
    
    try:
        verification = decrypt_secret(store["verification"], key)
        if verification != "VERIFICATION":
            raise ValueError("Invalid password")
    except Exception:
        print("Error: Invalid master password")
        sys.exit(1)
    
    return key


def cmd_set(args):
    store = load_store()
    if not store:
        print("Error: Store not initialized. Run 'init' first.")
        sys.exit(1)
    
    key = get_master_key(store)
    encrypted = encrypt_secret(args.value, key)
    store["secrets"][args.path] = encrypted
    save_store(store)
    log_operation("SET", args.path)
    print(f"Secret set at {args.path}")


def cmd_get(args):
    store = load_store()
    if not store:
        print("Error: Store not initialized. Run 'init' first.")
        sys.exit(1)
    
    key = get_master_key(store)
    
    if args.path not in store["secrets"]:
        print(f"Error: Secret not found at {args.path}")
        sys.exit(1)
    
    encrypted = store["secrets"][args.path]
    value = decrypt_secret(encrypted, key)
    log_operation("GET", args.path)
    print(value)


def cmd_list(args):
    store = load_store()
    if not store:
        print("Error: Store not initialized. Run 'init' first.")
        sys.exit(1)
    
    prefix = args.prefix
    paths = [p for p in store["secrets"].keys() if p.startswith(prefix)]
    
    log_operation("LIST", prefix)
    
    if not paths:
        print(f"No secrets found with prefix: {prefix}")
        return
    
    for path in sorted(paths):
        print(path)


def cmd_delete(args):
    store = load_store()
    if not store:
        print("Error: Store not initialized. Run 'init' first.")
        sys.exit(1)
    
    key = get_master_key(store)
    
    if args.path not in store["secrets"]:
        print(f"Error: Secret not found at {args.path}")
        sys.exit(1)
    
    del store["secrets"][args.path]
    save_store(store)
    log_operation("DELETE", args.path)
    print(f"Secret deleted from {args.path}")


def cmd_rotate(args):
    store = load_store()
    if not store:
        print("Error: Store not initialized. Run 'init' first.")
        sys.exit(1)
    
    old_key = get_master_key(store)
    
    new_password = getpass.getpass("Enter new master password: ")
    new_password_confirm = getpass.getpass("Confirm new master password: ")
    
    if new_password != new_password_confirm:
        print("Error: Passwords do not match")
        sys.exit(1)
    
    new_salt = os.urandom(SALT_SIZE)
    new_key = derive_key(new_password, new_salt)
    new_verification = encrypt_secret("VERIFICATION", new_key)
    
    new_secrets = {}
    for path, encrypted in store["secrets"].items():
        plaintext = decrypt_secret(encrypted, old_key)
        new_encrypted = encrypt_secret(plaintext, new_key)
        new_secrets[path] = new_encrypted
    
    new_store = {
        "salt": base64.b64encode(new_salt).decode("ascii"),
        "verification": new_verification,
        "secrets": new_secrets
    }
    
    try:
        with open(TEMP_FILE, "w") as f:
            json.dump(new_store, f, indent=2)
        
        os.replace(TEMP_FILE, STORAGE_FILE)
        
        log_operation("ROTATE", "root")
        print("Master password changed and all secrets re-encrypted successfully!")
    except Exception as e:
        if TEMP_FILE.exists():
            TEMP_FILE.unlink()
        print(f"Error during rotate: {e}")
        sys.exit(1)


def cmd_export(args):
    store = load_store()
    if not store:
        print("Error: Store not initialized. Run 'init' first.")
        sys.exit(1)
    
    key = get_master_key(store)
    
    if args.format == "env":
        for path, encrypted in store["secrets"].items():
            value = decrypt_secret(encrypted, key)
            env_name = path.upper().replace("/", "_")
            print(f"{env_name}={value}")
    
    log_operation("EXPORT", "all")


def main():
    parser = argparse.ArgumentParser(description="Lightweight Secret Management Tool")
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    subparsers.add_parser("init", help="Initialize the secrets store")
    
    set_parser = subparsers.add_parser("set", help="Store a secret")
    set_parser.add_argument("path", help="Path to store the secret")
    set_parser.add_argument("value", help="Secret value to store")
    
    get_parser = subparsers.add_parser("get", help="Retrieve a secret")
    get_parser.add_argument("path", help="Path of the secret")
    
    list_parser = subparsers.add_parser("list", help="List secrets paths with prefix")
    list_parser.add_argument("prefix", help="Prefix to filter paths (required)")
    
    delete_parser = subparsers.add_parser("delete", help="Delete a secret")
    delete_parser.add_argument("path", help="Path of the secret to delete")
    
    subparsers.add_parser("rotate", help="Rotate master password and re-encrypt secrets")
    
    export_parser = subparsers.add_parser("export", help="Export secrets")
    export_parser.add_argument("--format", required=True, choices=["env"], help="Export format")
    
    args = parser.parse_args()
    
    commands = {
        "init": cmd_init,
        "set": cmd_set,
        "get": cmd_get,
        "list": cmd_list,
        "delete": cmd_delete,
        "rotate": cmd_rotate,
        "export": cmd_export
    }
    
    commands[args.command](args)


if __name__ == "__main__":
    main()
