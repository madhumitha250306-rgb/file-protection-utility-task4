# File Protection Utility

A Python command-line utility built for the **VirtualWorks Cyber Security Internship** (`task4`). It safeguards sensitive files by transforming their contents into a password-protected format and restores them only when the valid password is provided.

## Features
- **Password-Based Key Derivation:** Uses `PBKDF2-HMAC-SHA256` with a random 16-byte salt to generate a unique key stream per file.
- **Controlled Access Verification:** Embeds a cryptographic password verifier so unauthorized users cannot corrupt or unlock files with an invalid password.
- **Lossless Restoration:** Restores text, documents, images, or binary files back to their exact original contents.
- **Zero External Dependencies:** Built completely with Python's standard library (`hashlib`, `os`, `base64`).

## How to Run
1. Clone the repository:
   ```bash
   git clone [https://github.com/madhumitha250306-rgb/file-protection-utility-task4.git](https://github.com/madhumitha250306-rgb/file-protection-utility-task4.git)
   cd file-protection-utility-task4
