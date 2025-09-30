import math
import re

# A small list of common passwords (you can expand with top 1000+)
COMMON_PASSWORDS = {"password", "123456", "123456789", "qwerty", "abc123", "iloveyou", "admin"}

def estimate_entropy(password: str) -> float:
    """Estimate entropy (naïve calculation)."""
    charset = 0
    if any(c.islower() for c in password):
        charset += 26
    if any(c.isupper() for c in password):
        charset += 26
    if any(c.isdigit() for c in password):
        charset += 10
    if any(not c.isalnum() for c in password):
        charset += 32
    if charset == 0:
        return 0.0
    return len(password) * math.log2(charset)

def has_sequence(password: str) -> bool:
    """Check if the password contains simple sequences like 1234, abcd."""
    sequences = ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"]
    for seq in sequences:
        for i in range(len(seq) - 3):
            if seq[i:i+4] in password:
                return True
    return False

def check_strength(password: str) -> dict:
    """Return score and label for password strength."""
    score = 0
    reasons = []

    # Length check
    if len(password) < 8:
        reasons.append("Too short (<8 chars)")
        score -= 20
    elif len(password) >= 12:
        score += 20
    else:
        score += 10

    # Character variety
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    score += classes * 10
    if classes < 2:
        reasons.append("Lacks variety (use upper/lower/digit/symbols)")

    # Common password check
    if password.lower() in COMMON_PASSWORDS:
        reasons.append("Common password found in blacklist")
        score -= 40

    # Sequence check
    if has_sequence(password):
        reasons.append("Contains simple sequence (e.g. 1234, abcd)")
        score -= 15

    # Entropy score
    entropy = estimate_entropy(password)
    if entropy < 28:
        reasons.append("Very low entropy")
        score -= 20
    elif entropy > 60:
        score += 20

    # Bound score
    score = max(0, min(score, 100))

    # Strength label
    if score < 20:
        label = "Very Weak"
    elif score < 40:
        label = "Weak"
    elif score < 60:
        label = "Moderate"
    elif score < 80:
        label = "Strong"
    else:
        label = "Very Strong"

    return {"score": score, "label": label, "reasons": reasons}

if __name__ == "__main__":
    pwd = input("Enter a password to check: ")
    result = check_strength(pwd)
    print(f"Strength: {result['label']} ({result['score']}/100)")
    if result["reasons"]:
        print("Issues:")
        for r in result["reasons"]:
            print(f"- {r}")
