# PassGuard - Secure Password Generator Web Application

PassGuard is a production-ready, cryptographically secure password generator web application. Actively utilizing modular design, clean architecture, and modern security best practices, the application offers a premium user experience styled in a Dark Blue theme with responsive light/dark toggling.

---

## 🔒 Security Architecture & Best Practices

PassGuard prioritizes cybersecurity and follows the **OWASP Top 10** guidelines to mitigate common vulnerabilities:

1. **Cryptographically Secure PRNG (CSPRNG)**:
   - Built around Python's `secrets` module and `os.urandom()`.
   - Never utilizes the insecure, predictable `random` module.
2. **Custom Entropy-Mixing (DRBG)**:
   - Avoids simple appending of usernames. Instead, combines the `username`, `current timestamp (time.time_ns())`, `os.urandom(32)`, and `secrets.token_bytes(32)` into a 512-bit seed pool (`hashlib.sha512`).
   - Implements a custom Deterministic Random Bit Generator (DRBG) using SHA-256 in counter mode.
   - **No Modulo Bias**: Implements rejection sampling (`randbelow`) to ensure all characters have equal mathematical probability of selection.
   - **Secure Shuffling**: Implements Fisher-Yates shuffle powered by the DRBG stream to prevent predictability in character layouts.
3. **Cross-Site Request Forgery (CSRF) Prevention**:
   - Enforced globally across the Flask backend using `Flask-WTF`.
   - Validated on both standard form posts and dynamic AJAX requests (token sent via `X-CSRFToken` request header).
4. **Injection Protection**:
   - Prevents **SQL Injection** by strictly utilizing the SQLAlchemy ORM for all database operations, generating parameterized queries.
   - Prevents **Cross-Site Scripting (XSS)** by validating and sanitizing usernames via Flask-WTF regex validation (`^[A-Za-z0-9_]+$`) and escaping HTML output in templates.
5. **Cybersecurity Audit Safety**:
   - Sensitive password strings are obfuscated in transit and hidden by default in the audit log UI using client-side password toggle buttons.
   - Password deletion and purge requests are protected by CSRF tokens and confirmation alerts.

---

## 🚀 Key Features

- **Dynamic AJAX Password Generation**: Generates passwords seamlessly without page reloads.
- **Rules Enforcement**: Each generated password guarantees at least:
  - 2 Uppercase letters
  - 2 Lowercase letters
  - 2 Digits
  - 2 Special characters (`!@#$%^&*()_+-={}[]|:;<>?/.~`)
- **Length Adjustability (8 - 64 characters)**: Powered by a smooth slider interface, defaulting to `16` characters.
- **Dynamic Password Strength Meter**: Updates in real-time as passwords are generated, based on entropy calculations.
- **Entropy Score (Shannon Entropy)**: Quantifies the security level of the password in bits (e.g. $E = L \times \log_2(R)$).
- **Clipboard Management**: Secure copy-to-clipboard functionality using the modern `navigator.clipboard` API with animated success toasts.
- **Obfuscated Audit History Log (`/history`)**: Lists all generated passwords with a search filter, hover-to-reveal toggles, export to CSV functionality, and individual or bulk log deletion.
- **Admin Dashboard (`/dashboard`)**: Displays real-time database analytics:
  - Total passwords generated
  - Passwords generated today (since midnight)
  - Details of the most recent password activity
  - Count of unique users
  - Live feed of the last 10 activities
- **Responsive Premium UI/UX**: Includes an animated mesh gradient background, rounded cards, glassmorphic filters, and a dark/light mode toggle with preference persistence in local storage.

---

## 📂 Folder Structure

```
secure-password-generator/
│
├── app.py                  # Flask Application Initialization & Factory
├── config.py               # Application Configurations (Load from Environment)
├── database.py             # DB Session & DB Initialization Script (Auto-Create DB)
├── models.py               # SQLAlchemy ORM Models (passwords table)
├── forms.py                # Flask-WTF Forms & Validation Rules
├── routes.py               # Blueprint Routes (Home, History, Dashboard API)
├── password_generator.py   # Cryptographically secure custom password generator module
├── requirements.txt        # PIP Dependencies list
├── README.md               # Extensive Setup & Setup Instructions
│
├── static/
│   ├── css/
│   │   └── style.css       # Core styling, Dark/Light mode tokens, backgrounds, & animations
│   ├── js/
│   │   └── script.js       # AJAX requests, copy button, strength meter, theme toggle
│   └── images/
│       └── logo.png        # Generated high-tech brand identity asset
│
└── templates/
    ├── base.html           # Shared layout, navbar, footer, scripts, & toasts
    ├── index.html          # Main password generator interface
    ├── history.html        # Paginated password history with CSV export & search
    └── dashboard.html      # Stats dashboard (Total, today's, most recent, user stats)
```

---

## 🛠️ Setup & Installation

### Prerequisites
- Python 3.12+ (Tested on 3.11.9+)
- MySQL Server (running locally or remotely)
- Pip package manager

### 1. Clone & Navigate to Workspace
Ensure you are in the application workspace:
```bash
cd "c:\Users\sripa\Downloads\Secure Password Generator"
```

### 2. Install Dependencies
Install all package requirements listed in `requirements.txt`:
```bash
pip install -r requirements.txt
```

### 3. MySQL Database Setup
1. Verify that your MySQL server is running. (On Windows, verify that the `MySQL80` service is running in Windows Services).
2. Configure credentials in the `.env` file in the project root:
   ```env
   # Database connection configuration
   DB_USER=root
   DB_PASSWORD=root
   DB_HOST=localhost
   DB_PORT=3306
   DB_NAME=password_manager
   ```
   *Note: If the database `password_manager` does not exist, the application will automatically create it upon launch!*

### 4. Run the Application
Start the Flask development server:
```bash
python app.py
```

Open your browser and navigate to:
[http://127.0.0.1:5000](http://127.0.0.1:5000)

---

## 📈 Verification & Testing
To run the automated test suite for the password generation rules, character distributions, and uniqueness parameters:
```bash
python "C:\Users\sripa\.gemini\antigravity-ide\scratch\test_password_generator.py"
```

---

## 🖼️ User Interface Preview

### Generator Screen
![Generator Page](static/images/logo.png)
*(The premium home page utilizes a dark blue background with card-based layouts and animated buttons.)*

---

## 🔮 Future Enhancements
- **Multi-factor Seed Injection**: Allow users to upload a custom keyfile to add as a third entropy source.
- **Passphrase Mode**: Generate readable but secure XKCD-style passphrases using a secure diceware dictionary.
- **Browser Extension**: Build a browser extension to auto-fill generated passwords into login forms.
- **User Authentication**: Add personal accounts so users can only view their own password generation history.
