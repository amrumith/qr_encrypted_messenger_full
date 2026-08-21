import qrcode, cv2
from pyzbar.pyzbar import decode
from crypto_utils import encrypt_message, decrypt_message

def create_qr(message, expiry, recipient_public_key_pem=None):
    data = encrypt_message(message, expiry, recipient_public_key_pem=recipient_public_key_pem)
    img = qrcode.make(data)
    path = "static/qr.png"
    img.save(path)
    return path

def read_qr_data(path):
    """Read the first QR code found in an image and return its embedded data as text.
    Raises an Exception if no QR code is found.
    """
    img = cv2.imread(path)
    codes = decode(img)
    if not codes:
        raise Exception("No QR code found")
    return codes[0].data.decode()

def decode_qr(path):
    data_text = read_qr_data(path)
    return decrypt_message(data_text)
