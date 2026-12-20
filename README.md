# Password Coach – Password Strength Checker

A privacy-first command-line password strength analyser that evaluates passwords the way an attacker tries to guess them—using breached password lookups, common word matching (including look-alike substitutions), sequences, keyboard rows, repeated characters, years, and dynamic programming—without ever printing, saving, or transmitting a password.

**Internship Task:** Workora Cyber Security – Task 1 of 7 (Password Strength Checker)

![Practice password results](screenshots/02-practice-password-results.png)

---

## Objectives

- Move beyond naive character-set meters that overrate predictable passwords like `P@ssw0rd2024`.
- Enforce a practical password policy aligned with NIST SP 800-63B guidance (length first, passphrase exception, username exclusion).
- Estimate realistic guessing cost in **bits of entropy** and **time to guess** (offline vs. online with lockout).
- Classify passwords into clear strength tiers (`Weak`, `Moderate`, `Strong`, `Exceptional`).
- Provide actionable improvement advice without ever exposing the password or any part of it.

---

## Features

- **Policy validation (`check_policy`)** – Checks minimum length, character variety (skipped for long passphrases), and prevents the username from appearing inside the password.
- **Naive vs. realistic entropy (`charset_bits` & `cheapest_cover`)** – Displays the simple character-set estimate alongside a realistic pattern-aware estimate.
- **Pattern detection** – Spots common words (any case, leet/look-alike substitutions), breached passwords, ascending/descending sequences (`find_sequences`), keyboard rows, repeated characters, and years (`1900`–`2039`).
- **Dynamic programming solver (`cheapest_cover`)** – Finds the lowest-bit sequence of patterns and brute-force characters covering the entire password, joining neighbouring brute-force characters.
- **Strength classification (`classify`)** – Assigns `Weak`, `Moderate`, `Strong`, or `Exceptional`, forcing any breached password to `Weak`.
- **Safe actionable advice (`advice`)** – Gives up to four prioritised recommendations without echoing the password.
- **Hidden interactive input** – Uses Python's `getpass` module so nothing is echoed while typing.
- **Batch analysis & CSV export** – Evaluates a practice CSV file and saves password-free results with `--report`.

---

## Password Policy Rules

| Rule | Default | Details |
| --- | --- | --- |
| Minimum length | `12` characters | Reports how many characters are still needed. |
| Lowercase letters | Required (`a`–`z`) | Skipped for passphrases of `20+` characters. |
| Uppercase letters | Required (`A`–`Z`) | Skipped for passphrases of `20+` characters. |
| Digits | Required (`0`–`9`) | Skipped for passphrases of `20+` characters. |
| Special characters | Required (ASCII symbols, incl. space) | Skipped for passphrases of `20+` characters. |
| Passphrase exception | `20+` characters | Follows NIST SP 800-63B: length beats forced complexity. |
| Username check | Must not contain username | Case-insensitive substring check when `--user` is provided. |

---

## Entropy Calculation & Strength Classification

### Simple (Naive) Character-Set Entropy
$$\text{bits} = \text{length} \times \log_2(\text{pool})$$

The pool sums the sizes of each character kind present: lowercase (`26`), uppercase (`26`), digit (`10`), ASCII symbol (`33`), and other/Unicode (`100`). Empty passwords return `0.0` bits.

### Realistic Pattern-Aware Entropy
Attack guesses multiply across independent parts, so bit costs add ($\log_2(g_1 \cdot g_2) = \log_2(g_1) + \log_2(g_2)$). `cheapest_cover()` runs left-to-right dynamic programming where `best[i]` is the minimum bit cost to cover `password[:i]`:

1. From each index `i`, evaluate one brute-force character step (`char_kind()[1]` guesses) and every pattern match starting at `i`.
2. Keep whichever transition produces the lowest cumulative bit cost at the step's end index.
3. Backtrack from `len(password)` to `0` to reconstruct the optimal chain, then merge adjacent brute-force characters into one part.

The final bit score is `min(pattern_cover_bits, charset_bits)`.

### Strength Classes

| Class | Entropy (bits) | Approximate offline guess time (100B guesses/s) |
| --- | --- | --- |
| **Weak** | `< 40` (or **any breached password**) | Under 11 seconds |
| **Moderate** | `40` to `< 60` | 11 seconds to ~4 months |
| **Strong** | `60` to `< 80` | ~4 months to ~383,000 years |
| **Exceptional** | `>= 80` | Over 383,000 years |

---

## Requirements & Setup

- **Python 3.10 or newer**
- **Standard library only** — no `pip install` packages required.

Check your Python version:

```powershell
python --version
```

---

## How to Run

Run all commands from the `starter/` directory:

```powershell
# 1. Interactive check (input is hidden as you type)
python coach.py

# 2. Interactive check with username rule
python coach.py --user yourname

# 3. Evaluate all practice passwords
python coach.py --file data/practice-passwords.csv

# 4. Evaluate practice passwords and save a password-free CSV report
python coach.py --file data/practice-passwords.csv --report results.csv

# 5. Run the automated verification suite (15 checks)
python check.py
```

---

## Actual Test Results

- **Automated checks (`python check.py`):** **15 of 15 checks passed.**
- **Practice dataset (`data/practice-passwords.csv`):** **21 passwords: 16 Weak, 2 Moderate, 1 Strong, 2 Exceptional.**
- **CSV report (`results.csv`):** 21 result rows, **0 leaked passwords**.
- **Individual checks verified:**
  - `P@ssw0rd2024` (look-alike swaps + year) → **Weak** (10 bits; simple meter says 79 bits).
  - `iloveyou123` (breach list) → **Weak** (6 bits; breached flagged first in advice).
  - `Kx9!mP2#qL` (random, 10 chars) → **Moderate** (45 bits).
  - `mQ7!rT2#xV9$kL4` (random, 15 chars) → **Strong** (66 bits).
  - `cobalt lantern breeze summit` (4-word passphrase) → **Exceptional** (127 bits).
  - `1234321` → overlapping runs detected as `(0, 4, 'up')` and `(3, 7, 'down')`.
  - `789:;` → stops at digit boundary (`(0, 3)` only).
  - `Student42!!xyz` with `--user student42` → flagged for containing the username.

---

## Screenshots

### 1. All 15 Automated Checks Passed
![All 15 checks passed](screenshots/01-all-tests-passed.png)

### 2. Practice Password Results Table
![Practice password results](screenshots/02-practice-password-results.png)

### 3. Weak Password Evaluation (Hidden Input)
![Weak password test](screenshots/03-weak-password-test.png)

### 4. Strong Passphrase Evaluation (Hidden Input)
![Strong password test](screenshots/04-strong-password-test.png)

### 5. Project Folder Structure
![Project files](screenshots/05-project-files.png)

---

## Security & Privacy Considerations

- **No password display:** Interactive input uses `getpass.getpass()`, and `coach.py` never echoes passwords.
- **No password storage:** `Report` omits the password field completely, and `--report results.csv` saves only labels, scores, guess times, policy counts, and part descriptions.
- **No external transmission:** All analysis runs locally offline using only the supplied practice datasets in `data/`.
- **Practice data only:** `data/common-words.txt`, `data/breached-sample.txt`, and `data/practice-passwords.csv` contain made-up practice entries. Never test real passwords from other people.
- **Known limitations:** The supplied word list (455 words) and breach sample (~10,000 entries) are intentionally compact for learning. Real-world estimators use larger dictionaries and also detect reversed words, full dates, and doubled words as single patterns. Offline time estimates assume 100 billion guesses/s (fast hash like MD5); slow hashes (bcrypt/Argon2) are much harder to crack offline.

---

## What I Learned

Building Password Coach showed why classic complexity rules alone can give users a false sense of security. A password like `P@ssw0rd2024` passes length and character-mix checks and scores 79 bits on a naive meter, yet falls to **10 bits** once common words, look-alike substitutions, and years are accounted for. Implementing the dynamic programming solver in `cheapest_cover()` made it clear how attackers combine the cheapest patterns across a password, and why long, unrelated passphrases provide dramatically stronger protection—while keeping privacy intact by never echoing or storing the password.
