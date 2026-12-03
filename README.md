# CodeAlpha_Login-and-Registration-System

A console-based **Login and Registration System** written in C++17 for **CodeAlpha C++ Programming Internship — Task 2**.

## Features

- **User Registration (`registerUser`)**: Accepts `username` and `password`, validates both against formatting and strength rules, and rejects duplicate usernames (case-insensitive check).
- **Secure Credential Storage**: Stores user records in a local database file (`users.db`) using **salted PBKDF2-HMAC-SHA256** (10,000 iterations, 16-byte random salt per user, constant-time hash verification) implemented in standard C++17 with zero external dependencies. Plaintext passwords are never written to disk.
- **User Login (`loginUser`)**: Reads stored credentials from `users.db`, derives the key using the stored salt, verifies identity in constant time, and reports clear success or error messages.
- **Password Management & Availability Check**: Supports changing an existing user's password (after verifying current credentials) and checking username availability.
- **Built-in Self-Test Suite (`--test`)**: Verifies SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 test vectors as well as registration, duplicate detection, login, and password update workflows.

## Local Web Interface (`docs/`)

In addition to the C++ console application (`main.cpp`), an interactive browser-based UI is included in [`docs/index.html`](docs/index.html):

- Open `docs/index.html` directly in any browser or serve `docs/` locally (uses PBKDF2-HMAC-SHA256 + `localStorage`, and supports exporting `users.db` in the same format as the C++ app).
- **GitHub Pages hosting**: in your GitHub repository **Settings → Pages**, select **Deploy from a branch** → `main` → `/docs`.

## Validation Rules

- **Username**: `3–24` characters; starts with a letter or digit; allows letters, digits, `_`, `-`, and `.` (no whitespace, `|`, consecutive special characters, or trailing `.`).
- **Password**: `8–64` characters; must include at least 1 uppercase letter, 1 lowercase letter, 1 digit, and 1 special character; cannot contain whitespace or match the username.

## Build & Run

### Using `g++` (MinGW / GCC / Linux / macOS)

```bash
g++ -std=c++17 -Wall -Wextra -O2 main.cpp -o login_system
./login_system
```

On Windows PowerShell (use `-std=c++14` if using an older MinGW/TDM-GCC such as GCC 4.9.x):

```powershell
g++ -std=c++14 -Wall -Wextra -O2 main.cpp -o login_system.exe
.\login_system.exe
```

### Using `cl` (MSVC Developer Command Prompt)

```bat
cl /EHsc /std:c++17 main.cpp /Fe:login_system.exe
login_system.exe
```

### Run Automated Self-Tests

```powershell
.\login_system.exe --test
```

## Example Usage

1. Select `1` to register a new account and enter a valid username and strong password.
2. Select `2` to log in using your registered credentials.
3. Select `3` to update your password, or `4` to check whether a username is available.
4. Credentials are persisted safely in `users.db` in the format:
   `username|pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>|<created_utc>`
