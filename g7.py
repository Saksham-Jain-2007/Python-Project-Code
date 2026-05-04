import os
import json
import base64
import random
import string
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# --- SecurityBase: Handles the Encryption Logic ---
class SecurityBase:
    def __init__(self, master_password):
        # Step 1: Convert the user's plain-text master password into a cryptographic key
        self.key = self._generate_key(master_password)
        # Step 2: Initialize the Fernet engine with that key for encryption/decryption
        self.fernet = Fernet(self.key)

    def _generate_key(self, password: str):
        """
        Derives a secure 32-byte key from the Master Password.
        KDF (Key Derivation Function) prevents brute-force attacks.
        """
        # Static salt adds randomness so identical passwords don't produce the same key
        salt = b'bankshield_static_salt' 
        
        # PBKDF2 algorithm stretches the password through 100,000 iterations
        # This makes it computationally expensive for hackers to guess
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        # Derives the key and encodes it in URL-safe Base64 for Fernet compatibility
        return base64.urlsafe_b64encode(kdf.derive(password.encode()))

    def encrypt_data(self, data: str):
        # Converts string to bytes, encrypts it, then returns it as a string
        return self.fernet.encrypt(data.encode()).decode()

    def decrypt_data(self, token: str):
        # Attempts to decrypt; if the master password was wrong, the key won't match
        try:
            return self.fernet.decrypt(token.encode()).decode()
        except Exception:
            # Catching errors prevents the program from crashing on wrong passwords
            return "ERROR: Decryption Failed (Wrong Master Password)"

# --- PasswordManager: Handles File Storage and Data Management ---
class PasswordManager(SecurityBase):
    def __init__(self, master_password):
        # Inherit encryption methods from SecurityBase
        super().__init__(master_password)
        self.filename = "vault.json" # Local file where encrypted data is stored
        self.data = self.load_vault() # Load existing data on startup

    def load_vault(self):
        # Checks if the file exists to avoid 'FileNotFound' errors
        if os.path.exists(self.filename):
            with open(self.filename, "r") as f:
                return json.load(f) # Read JSON format into a Python dictionary
        return {} # Return empty dictionary if no file exists yet

    def save_vault(self):
        # Writes the current dictionary (containing encrypted passwords) to the file
        with open(self.filename, "w") as f:
            json.dump(self.data, f, indent=4)

    def add_entry(self, site, password):
        # Encrypt the password before storing it to ensure privacy
        encrypted_pw = self.encrypt_data(password)
        self.data[site] = encrypted_pw
        self.save_vault() # Commit changes to the physical file
        print(f"[*] Credentials for {site} saved securely.")

# --- Security Tools: Helper functions for password health ---
def generate_password(length=16):
    # Combines letters, numbers, and symbols for maximum complexity
    chars = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(random.choice(chars) for i in range(length))

def check_strength(pwd):
    # Evaluates password based on 4 criteria: Length, Digits, Uppercase, Symbols
    score = sum([
        len(pwd) >= 12,
        any(c.isdigit() for c in pwd),
        any(c.isupper() for c in pwd),
        any(c in "!@#$%^&*" for c in pwd)
    ])
    if score >= 4: return "EXCELLENT"
    if score == 3: return "Strong"
    return "Moderate"

# --- Main Application Logic: User Interface ---
def main():
    print("--- BANKSHIELD SECURE SYSTEM ---")
    # Prompt user for the key to unlock the vault
    master_pwd = input("Enter Master Password to Unlock: ")
    manager = PasswordManager(master_pwd)

    while True:
        # Simple menu-driven loop
        print("\n[1] Add Entry [2] View All [3] Generate Password [4] Exit")
        choice = input("Select Option: ")

        if choice == "1":
            site = input("Enter Website/Service: ")
            pwd = input("Enter Password: ")
            manager.add_entry(site, pwd)
        elif choice == "2":
            print("\n--- DECRYPTED VAULT ---")
            # Loop through stored entries and decrypt them on-the-fly
            for site, enc_pwd in manager.data.items():
                print(f"Site: {site} | Password: {manager.decrypt_data(enc_pwd)}")
        elif choice == "3":
            size = int(input("Enter desired length: "))
            new_p = generate_password(size)
            print(f"Generated: {new_p} | Strength: {check_strength(new_p)}")
        elif choice == "4":
            print("Vault Locked. Goodbye!")
            break

if __name__ == "__main__":
    main()
