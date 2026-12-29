"""The password policy: how long and how varied a password must be, and which ones are never accepted."""

from typing import Any

MINIMUM_LENGTH = 8
# Passwords that open every list of leaked ones, and their usual Turkish counterparts. A longer list
# would need a download; the length requirement does most of the work.
COMMON = frozenset("""
    12345678 123456789 1234567890 0123456789 123123123 11111111 00000000 87654321 987654321 12341234 11223344 88888888
    password password1 password12 password123 passw0rd p@ssw0rd p@ssword iloveyou sunshine princess football baseball
    superman trustno1 whatever letmein1 welcome1 welcome123 admin123 admin1234 administrator qwerty12 qwerty123 qwertyui
    qwertyuiop 1q2w3e4r 1q2w3e4r5t 1qaz2wsx zaq12wsx asdfghjk asdfghjkl zxcvbnm1 abcd1234 abc12345 a1b2c3d4 changeme
    sifre123 sifre1234 sifre12345 parola123 parola1234 parola12345 galatasaray fenerbahce besiktas trabzonspor istanbul
    istanbul34 ankara06 turkiye1 turkiye123 seniseviyorum yonetici yonetici1 yonetici123 sentinel sentinel1 sentinel123
""".split())


def problem(password: str, username: str, rules: dict[str, Any]) -> str | None:
    """Why a password is not accepted, None when it is."""
    if len(password) < rules["min_length"]:
        return f"Parola en az {rules['min_length']} karakter olmalı"
    lowered = password.lower()
    if rules["block_common"]:
        if lowered in COMMON or len(set(lowered)) < 3:
            return "Bu parola çok yaygın; tahmin edilmesi kolay"
        if lowered == username.lower():
            return "Parola kullanıcı adıyla aynı olamaz"
    if rules["mixed"]:
        # Anything that is neither a letter nor a digit counts as a symbol, a space included.
        present = (
            any(character.islower() for character in password), any(character.isupper() for character in password),
            any(character.isdigit() for character in password), any(not character.isalnum() for character in password),
        )
        if sum(present) < 3:
            return "Parola küçük harf, büyük harf, rakam ve simgeden en az üçünü içermeli"
    return None
