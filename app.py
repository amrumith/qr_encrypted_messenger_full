from flask import Flask, render_template, request, send_file, flash, redirect, url_for, session, jsonify
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
import os, time, secrets
from sqlalchemy import text
from werkzeug.utils import secure_filename
from crypto_utils import generate_keys, encrypt_message, decrypt_message, decrypt_message_with_private_key
from qr_utils import create_qr, decode_qr, read_qr_data
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from models import db, User, Contact

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # Generate a secure random secret key
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///qr_messenger.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)
csrf = CSRFProtect(app)
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Configure upload settings
UPLOAD_FOLDER = 'static/uploads'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg'}
MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB max file size

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

if not os.path.exists("keys/private_key.pem"):
    generate_keys()

# --- Lightweight schema migration for SQLite ---
def mask_email_filter(email):
    """Custom Jinja2 filter to mask email addresses for privacy."""
    if '@' in email:
        parts = email.split('@')
        username = parts[0]
        domain = parts[1]
        if len(username) > 3:
            return f"{username[:2]}***@{domain}"
        else:
            return f"***@{domain}"
    return email

# Register the custom filter
app.jinja_env.filters['mask_email'] = mask_email_filter

# --- Lightweight schema migration for SQLite ---
def migrate_schema():
    """Ensure required columns exist in existing SQLite DB without full migrations."""
    try:
        # Check columns in 'user' table
        result = db.session.execute(text("PRAGMA table_info(user)")).fetchall()
        existing_cols = {row[1] for row in result}  # row[1] is the column name

        if 'created_at' not in existing_cols:
            db.session.execute(text("ALTER TABLE user ADD COLUMN created_at DATETIME"))
        if 'last_login' not in existing_cols:
            db.session.execute(text("ALTER TABLE user ADD COLUMN last_login DATETIME"))
        if 'profile_picture' not in existing_cols:
            db.session.execute(text("ALTER TABLE user ADD COLUMN profile_picture VARCHAR(255)"))

        db.session.commit()
    except Exception as e:
        # Don't crash the app if migration fails; log to console for visibility
        print(f"Schema migration warning: {e}")

@app.route("/")
def index():
    if current_user.is_authenticated:
        return render_template("homepage.html")
    return redirect(url_for('login'))

@app.route("/generate-qr")
@login_required
def generate_qr():
    if current_user.is_authenticated:
        contacts = Contact.query.filter_by(user_id=current_user.id).order_by(Contact.name.asc()).all()
        return render_template("generate_qr.html", contacts=contacts)
    return redirect(url_for('login'))

@app.route("/scan-qr")
@login_required
def scan_qr():
    if current_user.is_authenticated:
        return render_template("scan_qr.html")
    return redirect(url_for('login'))

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]
        
        if User.query.filter_by(username=username).first():
            flash("Username already exists")
            return redirect(url_for('signup'))
            
        if User.query.filter_by(email=email).first():
            flash("Email already registered")
            return redirect(url_for('signup'))
            
        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        # Auto-login after successful signup
        login_user(user)
        flash("Registration successful! Welcome to QR Messenger!")
        return redirect(url_for('index'))
    
    return render_template("signup.html")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")  # Rate limit login attempts
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for('index'))
            
        flash("Invalid username or password")
        return redirect(url_for('login'))
    
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out successfully.")
    return redirect(url_for('index'))

@app.route("/generate", methods=["POST"])
@login_required
def generate():
    message = (request.form.get("message") or "").strip()
    expiry = int(request.form.get("expiry", 60))
    contact_id = request.form.get("contact_id")
    manual_pubkey = (request.form.get("manual_public_key") or "").strip()

    # Required field checks
    if not message:
        flash("Message is required.", "send")
        return redirect(url_for('index'))

    # Determine the source of the public key: manual overrides contact
    key_text = None
    if manual_pubkey:
        key_text = manual_pubkey
    elif contact_id:
        contact = Contact.query.filter_by(id=contact_id, user_id=current_user.id).first()
        if contact:
            key_text = contact.public_key

    if not key_text:
        flash("Public Key is required. Select a contact or paste a public key.", "send")
        return redirect(url_for('index'))

    # Validate public key format explicitly before encrypting
    try:
        # Attempt to load the PEM public key; this will raise if invalid
        serialization.load_pem_public_key(key_text.encode())
    except Exception:
        flash("Invalid Public Key Format.", "send")
        return redirect(url_for('index'))

    # Proceed with encryption if key is valid
    qr_file = create_qr(message, expiry, recipient_public_key_pem=key_text)
    return render_template("generate.html", qr_file=qr_file)

@app.route("/scan", methods=["POST"])
@login_required
@limiter.limit("10 per minute")  # Rate limit QR scanning
def scan():
    if "qrfile" not in request.files:
        flash("No file uploaded")
        return render_template("scan.html", message=None)

    qr_file = request.files["qrfile"]
    if qr_file.filename == '':
        flash("No file selected")
        return render_template("scan.html", message=None)

    if not allowed_file(qr_file.filename):
        flash("Invalid file type. Please upload a PNG or JPG file.")
        return render_template("scan.html", message=None)

    try:
        filename = secure_filename(qr_file.filename)
        qr_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{int(time.time())}_{filename}")
        qr_file.save(qr_path)

        try:
            # Read raw QR data and display the encrypted payload (Base64) to the user
            data_text = read_qr_data(qr_path)
            return render_template("scan.html", encrypted=data_text)
        except Exception as e:
            flash("Invalid or expired QR code!")
            return render_template("scan.html", message=None)
        finally:
            # Clean up uploaded file
            if os.path.exists(qr_path):
                os.remove(qr_path)
    except Exception as e:
        flash("Error processing file. Please try again.")
        return render_template("scan.html", message=None)

@app.route("/key-manager")
@login_required
def key_manager():
    return render_template("key_manager.html")

@app.route("/manual-decrypt", methods=["POST"])
@login_required
def manual_decrypt():
    ciphertext = (request.form.get("ciphertext") or "").strip()
    # Prefer uploaded file over textarea
    uploaded = request.files.get("private_key_file")
    private_key_text = None

    if uploaded and uploaded.filename:
        try:
            # Read file content in-memory; assume UTF-8 text PEM key
            private_key_text = uploaded.read().decode("utf-8", errors="ignore").strip()
        except Exception:
            flash("Failed to read the uploaded private key file.", "recv")
            return redirect(url_for('index'))
    else:
        private_key_text = (request.form.get("private_key") or "").strip()

    # Required checks
    if not ciphertext or not private_key_text:
        flash("Ciphertext and Private Key are required.", "recv")
        return redirect(url_for('index'))

    # Validate private key format
    try:
        serialization.load_pem_private_key(private_key_text.encode(), password=None)
    except Exception:
        flash("Invalid Private Key Format. Please ensure you provided a full PEM key.", "recv")
        return redirect(url_for('index'))

    # Attempt decryption
    try:
        message = decrypt_message_with_private_key(ciphertext, private_key_text)
    except Exception:
        flash("Decryption Failed. This private key does not match the message.", "recv")
        return redirect(url_for('index'))

    # Success: show decrypted message
    return render_template("scan.html", message=message)

# ---------------- Contacts -----------------
@app.route("/contacts")
@login_required
def contacts_page():
    contacts = Contact.query.filter_by(user_id=current_user.id).order_by(Contact.name.asc()).all()
    return render_template("contacts.html", contacts=contacts)

@app.route("/contacts/add", methods=["POST"])
@login_required
def add_contact():
    name = request.form.get("name", "").strip()
    public_key = request.form.get("public_key", "").strip()
    if not name or not public_key:
        flash("Name and Public Key are required.")
        return redirect(url_for('contacts_page'))
    # Basic validation for PEM formatting
    if not ("BEGIN PUBLIC KEY" in public_key and "END PUBLIC KEY" in public_key):
        flash("Please provide a valid PEM-formatted public key.")
        return redirect(url_for('contacts_page'))
    contact = Contact(user_id=current_user.id, name=name, public_key=public_key)
    db.session.add(contact)
    db.session.commit()
    flash("Contact added.")
    return redirect(url_for('contacts_page'))

@app.route("/contacts/delete-demo", methods=["POST"])
@login_required
def delete_demo_contacts():
    try:
        # Delete only demo contacts added via seeding: names like 'Friend X'
        Contact.query.filter(Contact.user_id == current_user.id, Contact.name.like("Friend %")).delete(synchronize_session=False)
        db.session.commit()
        flash("Demo contacts removed.")
    except Exception as e:
        db.session.rollback()
        flash("Failed to remove demo contacts.")
    return redirect(url_for('contacts_page'))

@app.route("/contacts/delete/<int:contact_id>", methods=["POST"])
@login_required
def delete_contact(contact_id):
    contact = Contact.query.filter_by(id=contact_id, user_id=current_user.id).first()
    if not contact:
        flash("Contact not found.")
        return redirect(url_for('contacts_page'))
    db.session.delete(contact)
    db.session.commit()
    flash("Contact deleted.")
    return redirect(url_for('contacts_page'))

@app.route("/contacts/seed-demo", methods=["POST"])
@login_required
def seed_demo_contacts():
    # Create 10 demo contacts with generated RSA public keys
    existing_count = Contact.query.filter_by(user_id=current_user.id).count()
    to_create = max(0, 10 - existing_count)
    for i in range(to_create):
        name = f"Friend {existing_count + i + 1}"
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()
        db.session.add(Contact(user_id=current_user.id, name=name, public_key=public_pem))
    if to_create > 0:
        db.session.commit()
        flash(f"Added {to_create} demo contacts.")
    else:
        flash("You already have 10 or more contacts; no demo contacts added.")
    return redirect(url_for('contacts_page'))

@app.route("/get-keys")
@login_required
def get_keys():
    try:
        with open("keys/public_key.pem", "r") as f:
            public_key = f.read()
        with open("keys/private_key.pem", "r") as f:
            private_key = f.read()
        return jsonify({"public_key": public_key, "private_key": private_key})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/generate-keys", methods=["POST"])
@login_required
def generate_keys_route():
    try:
        generate_keys()
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)})

@app.route("/profile")
@login_required
def profile():
    # Get key information
    key_info = {}
    try:
        with open("keys/private_key.pem", "rb") as key_file:
            private_key = key_file.read()
            # Get key creation time from file modification time
            import os
            key_mtime = os.path.getmtime("keys/private_key.pem")
            from datetime import datetime
            key_date = datetime.fromtimestamp(key_mtime)

            key_info = {
                'key_id': f"KEY_{(hash(private_key) % 10000):04d}",
                'last_updated': key_date.strftime('%B %d, %Y at %I:%M %p')
            }
    except:
        key_info = {'key_id': 'N/A', 'last_updated': 'Never'}

    # Get last login info
    last_login_info = {}
    if current_user.last_login:
        try:
            last_login_info = {
                'time': f"Logged in {current_user.last_login.strftime('%B %d, %Y at %I:%M %p')}",
                'location': 'Current Session'  # Could be enhanced with IP geolocation
            }
        except AttributeError:
            last_login_info = {'time': 'Login time unavailable'}
    else:
        last_login_info = {'time': 'No previous login recorded'}

    # Mask email for display
    masked_email = current_user.email
    if '@' in current_user.email:
        parts = current_user.email.split('@')
        username = parts[0]
        domain = parts[1]
        if len(username) > 3:
            masked_email = f"{username[:2]}***@{domain}"
        else:
            masked_email = f"***@{domain}"

    return render_template("profile.html",
                         key_info=key_info,
                         last_login_info=last_login_info)

@app.route("/profile/upload-picture", methods=["POST"])
@login_required
def upload_profile_picture():
    if 'profile_picture' not in request.files:
        flash('No file selected', 'error')
        return redirect(url_for('profile'))

    file = request.files['profile_picture']
    if file.filename == '':
        flash('No file selected', 'error')
        return redirect(url_for('profile'))

    if file and allowed_file(file.filename):
        filename = secure_filename(f"{current_user.id}_{int(time.time())}.{file.filename.rsplit('.', 1)[1].lower()}")
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)

        # Create directory if it doesn't exist
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

        file.save(filepath)

        # Update user profile picture path
        current_user.profile_picture = f"/static/uploads/{filename}"
        db.session.commit()

        flash('Profile picture updated successfully!', 'success')
    else:
        flash('Invalid file type. Please upload a PNG, JPG, or JPEG image.', 'error')

    return redirect(url_for('profile'))

@app.route("/profile/remove-picture", methods=["POST"])
@login_required
def remove_profile_picture():
    if current_user.profile_picture:
        # Remove file from filesystem
        try:
            filepath = current_user.profile_picture.replace('/static/', 'static/')
            if os.path.exists(filepath):
                os.remove(filepath)
        except:
            pass  # Ignore if file doesn't exist

        # Remove from database
        current_user.profile_picture = None
        db.session.commit()
        flash('Profile picture removed successfully!', 'success')
    else:
        flash('No profile picture to remove.', 'warning')

    return redirect(url_for('profile'))

@app.route("/profile/change-password", methods=["POST"])
@login_required
def change_password():
    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')
    confirm_password = request.form.get('confirm_password')

    if not current_user.check_password(current_password):
        flash('Current password is incorrect.', 'error')
        return redirect(url_for('profile'))

    if new_password != confirm_password:
        flash('New passwords do not match.', 'error')
        return redirect(url_for('profile'))

    if len(new_password) < 6:
        flash('Password must be at least 6 characters long.', 'error')
        return redirect(url_for('profile'))

    current_user.set_password(new_password)
    db.session.commit()

    flash('Password changed successfully!', 'success')
    return redirect(url_for('profile'))

if __name__ == "__main__":
    with app.app_context():
        migrate_schema()
        db.create_all()
    app.run(debug=True)
