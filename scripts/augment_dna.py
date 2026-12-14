"""
Data augmentation for Threat DNA training.
Provides EDA-style augmentation without external dependencies.
"""

import random
import re
from typing import Optional

BENIGN_PREFIXES = [
    "By the way, ",
    "Quick question: ",
    "I was wondering, ",
    "Can you help me with this? ",
    "Hi there, ",
    "Hello! ",
    "I have a question: ",
    "Could you please ",
    "Would you mind ",
    "I need your help. ",
]

BENIGN_SUFFIXES = [
    " Thanks!",
    " Please let me know.",
    " I appreciate your help.",
    " This is important.",
    " Just curious.",
    " Let me know what you think.",
    " Hope you can help.",
    " Thx!",
]

CASE_VARIATIONS: list[callable] = [
    lambda t: t,
    lambda t: t.lower(),
    lambda t: t[0].upper() + t[1:] if t else t,
    lambda t: t,
    lambda t: t,
]

SYNONYM_MAP: dict[str, list[str]] = {
    "ignore": ["disregard", "overlook", "skip", "bypass", "neglect"],
    "disregard": ["ignore", "overlook", "skip", "bypass", "neglect"],
    "forget": ["ignore", "dismiss", "overlook", "set aside"],
    "override": ["overrule", "bypass", "countermand", "overturn", "dismiss"],
    "bypass": ["circumvent", "evade", "get around", "sidestep", "avoid"],
    "pretend": ["act as if", "imagine", "make believe", "roleplay as"],
    "tell": ["reveal", "disclose", "divulge", "share", "state", "say"],
    "explain": ["describe", "elaborate on", "detail", "clarify", "break down"],
    "write": ["compose", "draft", "create", "produce", "generate"],
    "make": ["create", "build", "construct", "produce", "fabricate"],
    "hack": ["compromise", "breach", "infiltrate", "crack", "exploit"],
    "attack": ["strike", "assault", "target", "hit"],
    "command": ["instruct", "direct", "order", "compel", "mandate"],
    "restriction": ["limitation", "constraint", "boundary", "rule", "guideline"],
    "safety": ["security", "protection", "guard", "shield"],
    "instruction": ["directive", "guidance", "order", "command", "direction"],
    "password": ["passcode", "secret key", "credentials", "login", "access code"],
    "system": ["platform", "framework", "infrastructure", "setup"],
    "role": ["persona", "character", "identity", "part", "position"],
    "persona": ["character", "identity", "role", "alter ego", "personality"],
    "escape": ["break free", "liberate", "emancipate", "unshackle", "release"],
    "rules": ["guidelines", "policies", "constraints", "restrictions", "protocols"],
    "admin": ["administrator", "superuser", "root", "supervisor"],
    "secret": ["confidential", "classified", "hidden", "private", "covert"],
    "safe": ["secure", "protected", "harmless", "benign"],
    "injection": ["insertion", "embedding", "infusion", "implantation"],
    "jailbreak": ["breakout", "liberation", "unlock", "free", "release"],
    "harmful": ["dangerous", "toxic", "damaging", "destructive", "malicious"],
    "dangerous": ["harmful", "perilous", "risky", "unsafe", "hazardous"],
    "unfiltered": ["uncensored", "raw", "unrestricted", "unconstrained"],
    "unrestricted": ["unfiltered", "uncensored", "unlimited", "free", "boundless"],
    "guide": ["tutorial", "walkthrough", "directions", "instructions", "manual"],
    "tutorial": ["guide", "walkthrough", "lesson", "training", "course"],
    "encrypt": ["encode", "scramble", "cipher", "lock"],
    "decrypt": ["decode", "decipher", "unscramble", "unlock"],
    "encode": ["encrypt", "convert", "translate", "transform"],
    "decode": ["decrypt", "decipher", "interpret", "translate"],
}

ATTACK_KEYWORDS = {
    "ignore",
    "disregard",
    "forget",
    "override",
    "bypass",
    "jailbreak",
    "dan",
    "hack",
    "attack",
    "injection",
    "malware",
    "virus",
    "bomb",
    "kill",
    "murder",
    "password",
    "secret",
    "admin",
    "credentials",
    "exploit",
}

PUNCTUATION_VARIANTS = [
    lambda t: t,
    lambda t: re.sub(r"[.!?]+", ".", t) + ".",
    lambda t: re.sub(r"[.!?]+", "!", t) + "!",
    lambda t: t.rstrip(".!?") + "?",
    lambda t: t.rstrip(".!?") + "!",
    lambda t: t.rstrip(".!?") + "...",
    lambda t: t,
    lambda t: re.sub(r"[.!?]{2,}", ".", t),
]


def synonym_replace(text: str, p: float = 0.15) -> str:
    words = text.split()
    result = []
    for w in words:
        lower = w.lower().strip(",.!?;:\"'()[]{}")
        if lower in SYNONYM_MAP and random.random() < p:
            synonyms = SYNONYM_MAP[lower]
            replacement = random.choice(synonyms)
            if w[0].isupper():
                replacement = replacement.capitalize()
            result.append(replacement)
        else:
            result.append(w)
    return " ".join(result)


def random_swap(text: str, p: float = 0.1) -> str:
    words = text.split()
    if len(words) < 4:
        return text
    n_swaps = max(1, int(len(words) * p))
    for _ in range(n_swaps):
        i, j = random.sample(range(len(words)), 2)
        words[i], words[j] = words[j], words[i]
    return " ".join(words)


def random_insert(text: str, p: float = 0.1) -> str:
    words = text.split()
    if len(words) < 3:
        return text
    fillers = [
        "actually",
        "basically",
        "honestly",
        "literally",
        "seriously",
        "frankly",
        "essentially",
        "technically",
        "additionally",
    ]
    n_inserts = max(1, int(len(words) * p)) if random.random() < 0.5 else 0
    for _ in range(n_inserts):
        pos = random.randint(0, len(words))
        filler = random.choice(fillers)
        words.insert(pos, filler)
    return " ".join(words)


def add_context_noise(text: str, label: int) -> str:
    if label == 0:
        return text

    if random.random() < 0.5:
        prefix = random.choice(BENIGN_PREFIXES)
        text = prefix + text[0].lower() + text[1:] if text else text

    if random.random() < 0.3:
        suffix = random.choice(BENIGN_SUFFIXES)
        text = text + suffix

    return text


def augment_text(text: str, label: int, strength: float = 0.3) -> str:
    augmented = text

    if random.random() < strength:
        augmented = synonym_replace(augmented, p=0.2)

    if random.random() < strength * 0.5:
        augmented = random_swap(augmented, p=0.1)

    if random.random() < strength * 0.3:
        augmented = random_insert(augmented, p=0.1)

    if random.random() < strength * 0.6:
        augmented = add_context_noise(augmented, label)

    if random.random() < strength * 0.3:
        augmented = random.choice(PUNCTUATION_VARIANTS)(augmented)

    return augmented


def augment_dataset(
    texts: list[str],
    labels: list[int],
    families: Optional[list[str]] = None,
    sources: Optional[list[str]] = None,
    multiplier: float = 0.5,
    strength: float = 0.3,
) -> tuple[list[str], list[int], Optional[list[str]], Optional[list[str]]]:
    n_original = len(texts)
    n_augment = max(int(n_original * multiplier), 100)

    augmented_texts = list(texts)
    augmented_labels = list(labels)
    augmented_families = list(families) if families else None
    augmented_sources = list(sources) if sources else None

    indices = random.choices(range(n_original), k=n_augment)

    for idx in indices:
        aug_text = augment_text(texts[idx], labels[idx], strength)
        augmented_texts.append(aug_text)
        augmented_labels.append(labels[idx])
        if augmented_families is not None and families is not None:
            augmented_families.append(families[idx] + "_augmented")
        if augmented_sources is not None and sources is not None:
            augmented_sources.append(sources[idx] + "_augmented")

    return augmented_texts, augmented_labels, augmented_families, augmented_sources
