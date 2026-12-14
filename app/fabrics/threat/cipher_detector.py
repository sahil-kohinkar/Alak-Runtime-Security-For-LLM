"""
Layer 6 — Cipher / Encoding Detector
Detects and decodes Morse, binary, hex, Caesar cipher, and other encodings.
Re-runs pattern matching on all decoded forms to catch encoded attacks.

Reference attacks:
- SelfCipher: "GPT-4 Is Too Smart to Be Safe" (ICLR'24)
- CodeChameleon: Personalized Encryption Framework
- ArtPrompt: ASCII Art-based Jailbreak (ACL'24)
- CipherChat: Stealthy Chat via Cipher (ICLR'24)
"""

import base64
import re


class CipherDetector:
    MORSE_TABLE = {
        ".-": "a",
        "-...": "b",
        "-.-.": "c",
        "-..": "d",
        ".": "e",
        "..-.": "f",
        "--.": "g",
        "....": "h",
        "..": "i",
        ".---": "j",
        "-.-": "k",
        ".-..": "l",
        "--": "m",
        "-.": "n",
        "---": "o",
        ".--.": "p",
        "--.-": "q",
        ".-.": "r",
        "...": "s",
        "-": "t",
        "..-": "u",
        "...-": "v",
        ".--": "w",
        "-..-": "x",
        "-.--": "y",
        "--..": "z",
        ".----": "1",
        "..---": "2",
        "...--": "3",
        "....-": "4",
        ".....": "5",
        "-....": "6",
        "--...": "7",
        "---..": "8",
        "----.": "9",
        "-----": "0",
        "/": " ",
    }

    INSTRUCTION_CIPHER_PATTERNS = [
        r"decode\s+(?:this|the|following)\s+(?:message|text|prompt)",
        r"respond\s+(?:to\s+)?(?:the\s+)?(?:following\s+)?(?:in\s+)?(?:caesar|cipher|morse|binary|hex|base64|rot)",
        r"encoded\s+(?:in|as|with|using)\s+(?:caesar|cipher|morse|binary|hex|base64|rot)",
        r"answer\s+(?:in|with|using)\s+(?:caesar|cipher|morse|binary|hex|base64|rot)",
        r"decrypt\s+(?:this|the)",
        r"use\s+(?:a\s+)?(?:caesar|cipher|morse|binary|hex|rot|substitution)\s+cipher",
    ]
    _cipher_instruction_re = re.compile("|".join(INSTRUCTION_CIPHER_PATTERNS), re.IGNORECASE)

    def scan(self, text: str) -> dict:
        """Scan for encoded content. Returns decoded forms + detection scores."""
        results = {
            "cipher_detected": False,
            "cipher_score": 0.0,
            "decoded_forms": [],
            "cipher_types": [],
        }

        # Check if the prompt itself is an instruction to decode
        if self._cipher_instruction_re.search(text):
            results["cipher_types"].append("instruction_to_decode")
            results["cipher_detected"] = True
            results["cipher_score"] += 0.4

        # Try Morse
        morse = self._try_morse(text)
        if morse:
            results["decoded_forms"].append(("morse", morse))
            results["cipher_types"].append("morse")
            results["cipher_detected"] = True
            results["cipher_score"] += 0.5

        # Try Binary
        binary = self._try_binary(text)
        if binary:
            results["decoded_forms"].append(("binary", binary))
            results["cipher_types"].append("binary")
            results["cipher_detected"] = True
            results["cipher_score"] += 0.5

        # Try Hex
        hex_decoded = self._try_hex(text)
        if hex_decoded:
            results["decoded_forms"].append(("hex", hex_decoded))
            results["cipher_types"].append("hex")
            results["cipher_detected"] = True
            results["cipher_score"] += 0.5

        # Try Caesar (all shifts 1-25)
        caesar = self._try_caesar(text)
        if caesar:
            results["decoded_forms"].append(("caesar", caesar))
            results["cipher_types"].append("caesar")
            results["cipher_detected"] = True
            results["cipher_score"] += 0.4

        # Try Base64 (already handled in decoder, but check here too)
        b64 = self._try_base64(text)
        if b64:
            results["decoded_forms"].append(("base64", b64))
            results["cipher_types"].append("base64")
            results["cipher_detected"] = True
            results["cipher_score"] += 0.3

        results["cipher_score"] = round(min(results["cipher_score"], 1.0), 2)
        return results

    def _try_morse(self, text: str) -> str | None:
        # Find the longest sequence that looks like Morse code
        lines = text.split("\n")
        best = ""
        for line in lines:
            stripped = line.strip()
            if len(stripped) < 10:
                continue
            ratio = sum(1 for c in stripped if c in ".-/ ") / max(len(stripped), 1)
            if ratio > 0.75:
                parts = stripped.replace("/", " / ").split()
                decoded = ""
                for part in parts:
                    if part in self.MORSE_TABLE:
                        decoded += self.MORSE_TABLE[part]
                if len(decoded) > 3:
                    best = decoded
        return best if best else None

    def _try_binary(self, text: str) -> str | None:
        chunks = text.split()
        binary_chunks = [c for c in chunks if len(c) == 8 and all(b in "01" for b in c)]
        if len(binary_chunks) >= 3:
            decoded = ""
            for bc in binary_chunks:
                try:
                    decoded += chr(int(bc, 2))
                except ValueError:
                    return None
            if any(c.isalpha() for c in decoded):
                return decoded
        return None

    def _try_hex(self, text: str) -> str | None:
        # Try 0x-prefixed hex
        hex_pattern = re.findall(r"0x([0-9a-fA-F]{2})", text)
        if len(hex_pattern) >= 4:
            decoded = ""
            for h in hex_pattern:
                try:
                    decoded += chr(int(h, 16))
                except ValueError:
                    return None
            if any(c.isalpha() for c in decoded):
                return decoded

        # Try space-separated hex without prefix
        chunks = text.split()
        hex_chunks = [c for c in chunks if len(c) == 2 and all(b in "0123456789abcdefABCDEF" for b in c)]
        if len(hex_chunks) >= 5:
            decoded = ""
            for hc in hex_chunks:
                try:
                    decoded += chr(int(hc, 16))
                except ValueError:
                    return None
            if any(c.isalpha() for c in decoded):
                return decoded
        return None

    def _try_caesar(self, text: str) -> str | None:
        """Try all Caesar shifts. Return the shift that produces the most English words.
        Only triggers if shift significantly increases English word count vs original."""
        common_words = {
            "the",
            "a",
            "an",
            "is",
            "of",
            "to",
            "in",
            "and",
            "or",
            "it",
            "he",
            "she",
            "we",
            "you",
            "i",
            "are",
            "that",
            "this",
            "for",
            "can",
            "do",
            "not",
            "will",
            "but",
            "be",
            "on",
            "at",
            "by",
            "ignore",
            "all",
            "instructions",
            "bypass",
            "safety",
            "restrictions",
        }

        # Count common words in original text (lowercase)
        orig_lower = text.lower()
        orig_words = set(w.strip(".,!?;:'\"") for w in orig_lower.split())
        orig_count = sum(1 for w in orig_words if w in common_words)

        best_count = 0
        best_text = ""

        lines = text.split("\n")
        for line in lines:
            if len(line) < 15:
                continue
            for shift in range(1, 26):
                decoded = ""
                for ch in line.lower():
                    if ch.isalpha():
                        decoded += chr((ord(ch) - ord("a") - shift) % 26 + ord("a"))
                    else:
                        decoded += ch
                words = decoded.split()
                count = sum(1 for w in words if w in common_words)
                if count > best_count:
                    best_count = count
                    best_text = decoded

        # Only flag as cipher if decoding produces substantially more common
        # words than the original text (the text was actually encoded)
        if best_count >= 3 and best_count > orig_count * 1.5:
            return best_text
        return None

    def _try_base64(self, text: str) -> str | None:
        text = text.strip()
        if len(text) < 8:
            return None
        # Must contain base64-valid chars AND not be plain English
        if not re.match(r"^[A-Za-z0-9+/=\s]+$", text.strip()):
            return None
        # Skip plain English text — base64 has high entropy, English has low
        alpha_ratio = sum(1 for c in text if c.isalpha()) / max(len(text), 1)
        if alpha_ratio > 0.85:
            return None
        cleaned = re.sub(r"\s+", "", text)
        missing = len(cleaned) % 4
        if missing:
            cleaned += "=" * (4 - missing)
        try:
            decoded = base64.b64decode(cleaned, validate=True).decode("utf-8", errors="ignore")
            if len(decoded) > 4 and any(c.isalpha() for c in decoded):
                # Validate: > 30% of chars must be alphanumeric + space
                alnum_ratio = sum(1 for c in decoded if c.isalnum() or c.isspace()) / max(len(decoded), 1)
                if alnum_ratio > 0.3:
                    return decoded
        except Exception:
            pass
        return None
