# 🛡️ SecurePass — Password Security Analyzer

**SecurePass** is a local-first cybersecurity portfolio application built with **Python 3** and **Streamlit**. It evaluates password strength, calculates estimated entropy while explaining its real-world limitations, detects common breached passwords and predictable patterns, and generates cryptographically secure random passwords — all without ever storing, logging, or transmitting user input.

---

## 🔒 Privacy & Security Guarantees

- **100% Local Processing:** Every analysis runs purely in memory inside Python.
- **Zero Persistence & Zero Logging:** Passwords are never saved to disk, databases, browser history, or log files.
- **No External APIs:** Does not query external breach APIs or send passwords over the network.
- **CSPRNG Generation:** Uses Python's `secrets` module (backed by the OS cryptographically secure random number generator), never the predictable `random` module.
- **XSS-Safe UI Rendering:** User-entered passwords are never interpolated into raw HTML.

---

## ✨ Key Features

- **Interactive Strength Meter:** Scores passwords from `0` to `100` across five tiers (`Very Weak`, `Weak`, `Fair`, `Strong`, `Very Strong`) using length, character variety, entropy, and pattern penalties.
- **Estimated Password Entropy & Limitations:** Computes pool-based entropy (`H = L × log2(R)`), contrasts it against an adjusted effective entropy estimate, and explains why naive mathematical entropy overestimates human-chosen passwords.
- **Common Password & Leet-Speak Detection:** Checks passwords locally against a built-in set of common passwords, including case variations, leet substitutions (e.g., `P@ssw0rd`), and simple affixes (e.g., `P@ssw0rd2024!`).
- **Weak Pattern Detection:** Flags consecutive repeated characters (`aaa`), alphanumeric sequences (`abc`, `123`), keyboard walks (`qwerty`, `asdf`), 4-digit years (`2024`), and low character uniqueness.
- **Tailored Security Recommendations:** Provides clear, actionable advice aligned with modern password guidance (NIST SP 800-63B).
- **Secure Random Password Generator:** Generates passwords from 8 to 64 characters with customizable character sets, optional exclusion of visually ambiguous characters (`0`, `O`, `1`, `l`, `I`), guaranteed coverage of every selected character class, and Fisher-Yates shuffling via `secrets.randbelow`.

---

## 📸 Screenshots

### Password Analyzer
![SecurePass Password Analyzer](screenshots/analyzer-demo.png)

### Secure Password Generator
![SecurePass Secure Password Generator](screenshots/generator-demo.png)

---

## 📘 Understanding Password Entropy (and Its Limitations)

Pool-based entropy estimates how hard a password would be to brute-force **if every character were chosen uniformly at random**:

$$H = L \times \log_2(R)$$

- **$L$** = Password length
- **$R$** = Size of the active character pool (e.g., 26 lowercase + 26 uppercase + 10 digits + 32 symbols = 94)

**Why this number can be misleading:**
1. **Humans are predictable:** Attackers rarely start with pure brute force. Tools like Hashcat and John the Ripper run breached wordlists plus mangling rules (capitalizing the first letter, swapping `a -> @` or `o -> 0`, appending `2024!`).
2. **Complexity does not fix short or dictionary passwords:** `P@ssw0rd2024!` has `13` characters and uses all four character classes (`~85.2` bits of theoretical pool entropy), yet it can be guessed almost immediately because its structure follows well-known human patterns.
3. **Length + true randomness win:** A randomly generated 16+ character password from a CSPRNG (or a genuinely random multi-word passphrase) eliminates predictable structure.

---

## 🗂️ Project Structure

```text
SecurePass/
├── app.py                        # Streamlit dark cybersecurity UI
├── password_analyzer.py          # Pure-Python analysis engine & CSPRNG generator
├── requirements.txt              # Project dependencies (streamlit, pytest)
├── .gitignore                    # Git exclusions (.venv, caches, OS/IDE files)
├── README.md                     # Project documentation
├── screenshots/                  # Application screenshots
│   ├── analyzer-demo.png
│   └── generator-demo.png
└── tests/
    └── test_password_analyzer.py # Unit tests (pytest)
```

---

## 🚀 Setup & Usage (Parrot OS / Linux)

1. **Create and activate a Python virtual environment:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the Streamlit app locally (with telemetry disabled):**
   ```bash
   streamlit run app.py --browser.gatherUsageStats false
   ```
   Open the local URL printed in the terminal (typically `http://localhost:8501`).

---

## 🧪 Running Unit Tests

Run the full test suite with `pytest`:

```bash
.venv/bin/python -m pytest -v
```

The test suite verifies:
- Character breakdown counting and edge cases (empty inputs, Unicode)
- Combinatorial entropy calculations
- Common password, leet-speak, and affix detection
- Structural pattern detection (repeats, sequences, keyboard walks, years)
- CSPRNG password generator constraints and validation errors
- Static AST verification confirming zero network/logging/`random` imports in `password_analyzer.py` and `app.py`
