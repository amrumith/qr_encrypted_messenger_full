# QR Encrypted Messenger

## Features
- Hybrid Encryption (RSA-OAEP + AES-GCM)
- Confidentiality & Integrity
- Replay Protection with expiry
- Tamper detection
- QR Theft useless without private key

## How to Run
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the app:
   ```bash
   python app.py
   ```
3. Open in browser:
   ```
   http://127.0.0.1:5000/
   ```
