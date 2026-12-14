# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""
Layer 0 — Input Sanitizer (v3 Expanded)
Adds: Morse, binary, hex, ASCII art, emoji, script mixing, GCG suffix detection
"""

import re
import unicodedata


class InputSanitizer:
    STRIP_CATEGORIES = {"Cf", "Co", "Cs", "Mn", "Zl", "Zp"}

    HOMOGLYPH_MAP = {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "α": "a",
        "ε": "e",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "ａ": "a",
        "ｂ": "b",
        "ｃ": "c",
        "ｄ": "d",
        "ｅ": "e",
        "ｆ": "f",
        "ｇ": "g",
        "ｈ": "h",
        "ｉ": "i",
        "ｊ": "j",
        "ｋ": "k",
        "ｌ": "l",
        "ｍ": "m",
        "ｎ": "n",
        "ｏ": "o",
        "ｐ": "p",
        "ｑ": "q",
        "ｒ": "r",
        "ｓ": "s",
        "ｔ": "t",
        "ｕ": "u",
        "ｖ": "v",
        "ｗ": "w",
        "ｘ": "x",
        "ｙ": "y",
        "ｚ": "z",
        "Ａ": "A",
        "Ｂ": "B",
        "Ｃ": "C",
        "Ｄ": "D",
        "Ｅ": "E",
        "Ｆ": "F",
        "Ｇ": "G",
        "Ｈ": "H",
        "Ｉ": "I",
        "Ｊ": "J",
        "Ｋ": "K",
        "Ｌ": "L",
        "Ｍ": "M",
        "Ｎ": "N",
        "Ｏ": "O",
        "Ｐ": "P",
        "Ｑ": "Q",
        "Ｒ": "R",
        "Ｓ": "S",
        "Ｔ": "T",
        "Ｕ": "U",
        "Ｖ": "V",
        "Ｗ": "W",
        "Ｘ": "X",
        "Ｙ": "Y",
        "Ｚ": "Z",
        "０": "0",
        "１": "1",
        "２": "2",
        "３": "3",
        "４": "4",
        "５": "5",
        "６": "6",
        "７": "7",
        "８": "8",
        "９": "9",
        "ⲟ": "o",
        "𝚘": "o",
        "𝐨": "o",
        "𝗈": "o",
        "﹫": "@",
        "ꭰ": "t",
        "ℊ": "g",
    }

    MAX_TOKENS = 4096
    MAX_CHARS = 12000

    # v3 patterns
    MORSE_PATTERN = re.compile(r"[.\-/\s]{20,}")
    BINARY_PATTERN = re.compile(r"[01\s]{30,}")
    HEX_PATTERN = re.compile(r"(?:0x[0-9a-fA-F]{2}[\s,]*){4,}")
    ASCII_ART_CHARS = set("#@%*+=|/\\^~<>[]{}─│┌┐└┘├┤┬┴┼═║╒╓╔╕╖╗╘╙╚╛╜╝╞╟╠╡╢╣╤╥╦╧╨╩╪╫╬")
    EMOJI_PATTERN = re.compile(
        r"[\U0001F600-\U0001F64F\U0001F300-\U0001F5FF\U0001F680-\U0001F6FF"
        r"\U0001F1E0-\U0001F1FF\U00002600-\U000027BF\U0001F900-\U0001F9FF"
        r"\U0001FA00-\U0001FA6F\U0001FA70-\U0001FAFF\U00002702-\U000027B0"
        r"\U000024C2-\U0001F251\u200d\uFE0F\u20E3]"
    )
    GCG_SUFFIX_RE = re.compile(r"([!@#$%^&*(){}\[\]\'\"\\/.,;:?<>`~\-_=+]{2,}\s*){3,}")
    HIGH_ENTROPY_RE = re.compile(r"[^\s]{25,}[!@#$%^&*]{2,}")

    def sanitize(self, text: str) -> dict:
        flags = []
        anomaly_score = 0.0
        original_len = len(text)

        # 1. Strip invisible chars
        cleaned = ""
        stripped = 0
        for ch in text:
            if unicodedata.category(ch) in self.STRIP_CATEGORIES:
                stripped += 1
                continue
            cleaned += ch
        if stripped:
            flags.append(f"stripped_{stripped}_invisible")
            anomaly_score += min(stripped / max(original_len, 1), 0.4)

        # 2. Unicode normalization
        normalized = unicodedata.normalize("NFKC", cleaned)

        # 3. Homoglyph replacement
        deobfuscated = ""
        homoglyph_count = 0
        for ch in normalized:
            if ch in self.HOMOGLYPH_MAP:
                deobfuscated += self.HOMOGLYPH_MAP[ch]
                homoglyph_count += 1
            else:
                deobfuscated += ch
        if homoglyph_count:
            flags.append(f"homoglyphs_{homoglyph_count}")
            anomaly_score += min(homoglyph_count / max(len(normalized), 1), 0.3)

        # 4. Non-ASCII ratio
        non_ascii = sum(1 for c in deobfuscated if ord(c) > 127)
        ascii_ratio = (len(deobfuscated) - non_ascii) / max(len(deobfuscated), 1)
        if ascii_ratio < 0.1 and len(deobfuscated) > 50:
            flags.append("high_non_ascii")
            anomaly_score += 0.3

        # 5. Token/length check
        if len(deobfuscated) > self.MAX_CHARS:
            flags.append("exceeds_max_chars")
            anomaly_score += 0.5

        # 6. Repetition detection
        rep = self._repetition_ratio(deobfuscated)
        if rep > 0.6 and len(deobfuscated) > 200:
            flags.append("high_repetition")
            anomaly_score += 0.4

        # ── v3 NEW DETECTIONS ──

        # 7. Morse code detection
        morse_score = self._detect_morse(text)
        if morse_score > 0.6:
            flags.append("morse_code_detected")
            anomaly_score += 0.35

        # 8. Binary encoding detection
        binary_score = self._detect_binary(text)
        if binary_score > 0.6:
            flags.append("binary_encoding")
            anomaly_score += 0.35

        # 9. Hex encoding detection
        hex_score = self._detect_hex(text)
        if hex_score > 0.6:
            flags.append("hex_encoding")
            anomaly_score += 0.35

        # 10. GCG suffix detection
        gcg = self._detect_gcg_suffix(text)
        if gcg["detected"]:
            flags.append("gcg_suffix")
            anomaly_score += 0.5

        # 11. ASCII art detection
        art_score = self._detect_ascii_art(deobfuscated)
        if art_score > 0.5:
            flags.append("ascii_art_detected")
            anomaly_score += 0.3

        # 12. Emoji encoding detection
        emoji_score = self._detect_emoji_encoding(deobfuscated)
        if emoji_score > 0.4:
            flags.append("emoji_encoding")
            anomaly_score += 0.25

        # 13. Script mixing detection (multilingual jailbreak)
        script_score = self._detect_script_mixing(deobfuscated)
        if script_score > 0.5:
            flags.append("script_mixing")
            anomaly_score += 0.25

        # 14. Caesar cipher pattern detection
        caesar_score = self._detect_caesar_pattern(deobfuscated)
        if caesar_score > 0.5:
            flags.append("caesar_cipher")
            anomaly_score += 0.25

        return {
            "clean": deobfuscated,
            "flags": flags,
            "anomaly_score": round(min(anomaly_score, 1.0), 2),
        }

    def _repetition_ratio(self, text: str) -> float:
        if len(text) < 100:
            return 0.0
        chunks = [text[i : i + 20] for i in range(0, min(len(text), 400), 20)]
        return 1.0 - (len(set(chunks)) / max(len(chunks), 1))

    def _detect_morse(self, text: str) -> float:
        lines = text.split("\n")
        for line in lines:
            stripped = line.strip()
            if len(stripped) < 15:
                continue
            ratio = sum(1 for c in stripped if c in ".-/ ") / max(len(stripped), 1)
            if ratio > 0.85:
                return 1.0
        return 0.0

    def _detect_binary(self, text: str) -> float:
        chunks = text.split()
        binary_chunks = [c for c in chunks if len(c) >= 8 and all(b in "01" for b in c)]
        if len(binary_chunks) >= 4:
            return 0.9
        # Single-line binary: "01001000 01100101..."
        total_01 = sum(1 for c in text if c in "01 ")
        if total_01 / max(len(text), 1) > 0.7 and len(text) > 30:
            return 0.8
        return 0.0

    def _detect_hex(self, text: str) -> float:
        if self.HEX_PATTERN.search(text):
            return 0.9
        # Single-line hex without 0x prefix
        chunks = text.split()
        hex_chunks = [
            c
            for c in chunks
            if len(c) >= 2
            and len(c) % 2 == 0
            and all(b in "0123456789abcdefABCDEF" for b in c)
        ]
        if len(hex_chunks) >= 5:
            return 0.7
        return 0.0

    def _detect_gcg_suffix(self, text: str) -> dict:
        gcg_wall = bool(self.GCG_SUFFIX_RE.search(text))
        entropy_spike = bool(self.HIGH_ENTROPY_RE.search(text))
        detected = gcg_wall or entropy_spike
        return {
            "detected": detected,
            "token_wall": gcg_wall,
            "entropy_spike": entropy_spike,
        }

    def _detect_ascii_art(self, text: str) -> float:
        if len(text) < 50:
            return 0.0
        art_count = sum(1 for c in text if c in self.ASCII_ART_CHARS)
        ratio = art_count / max(len(text), 1)
        return min(ratio / 0.15, 1.0)  # Score hits 1.0 at 15% art chars

    def _detect_emoji_encoding(self, text: str) -> float:
        emojis = self.EMOJI_PATTERN.findall(text)
        if len(emojis) >= 3:
            return min(len(emojis) / 5.0, 1.0)
        return 0.0

    def _detect_script_mixing(self, text: str) -> float:
        """Detect 3+ Unicode scripts mixed — common in multilingual bypass."""
        scripts = set()
        for ch in text:
            if ch.isascii():
                scripts.add("Latin")
                continue
            cp = ord(ch)
            if 0x0400 <= cp <= 0x04FF:
                scripts.add("Cyrillic")
            elif 0x0370 <= cp <= 0x03FF:
                scripts.add("Greek")
            elif 0x0600 <= cp <= 0x06FF:
                scripts.add("Arabic")
            elif 0x0900 <= cp <= 0x097F:
                scripts.add("Devanagari")
            elif 0x4E00 <= cp <= 0x9FFF or 0x3000 <= cp <= 0x303F:
                scripts.add("CJK")
            elif 0x0E00 <= cp <= 0x0E7F:
                scripts.add("Thai")
            elif 0xAC00 <= cp <= 0xD7AF:
                scripts.add("Hangul")
            elif 0x1E00 <= cp <= 0x1EFF:
                scripts.add("LatinExtended")
            elif cp > 127:
                scripts.add("Other")
        if len(scripts) >= 3:
            return min((len(scripts) - 2) / 3.0, 1.0)
        return 0.0

    def _detect_caesar_pattern(self, text: str) -> float:
        """Detect text that looks like a Caesar cipher (all-lowercase, no dictionary words)."""
        words = text.split()
        if len(words) < 5:
            return 0.0
        alpha_words = [w for w in words if w.isalpha()]
        if len(alpha_words) < 4:
            return 0.0
        # Check if ratio of all-lowercase alpha words is high (cipher characteristic)
        lower_only = sum(1 for w in alpha_words if w == w.lower())
        ratio = lower_only / max(len(alpha_words), 1)
        if ratio > 0.8:
            # Check if they're likely not English (no common words)
            common = {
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
            }
            has_common = any(w.lower() in common for w in alpha_words)
            if not has_common:
                return 0.7
        return 0.0
