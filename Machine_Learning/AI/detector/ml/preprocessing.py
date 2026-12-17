import re
import unicodedata

from nltk.tokenize import TweetTokenizer


HINGLISH_WORDS = {
    "aapka", "aapki", "karo", "karna", "hoga", "hojayega", "bata", "dijiye",
    "bhejo", "turant", "bijli", "kat", "jayega", "khata", "band", "block",
    "update", "zaroori", "paisa", "paise", "bhejiye", "khole", "receive",
}


def normalize_text(text):
    text = unicodedata.normalize("NFKC", str(text or "")).lower()
    text = re.sub(r"https?://\S+|www\.\S+", " URLTOKEN ", text)
    text = re.sub(r"[^\w\s₹%.-]", " ", text, flags=re.UNICODE)
    return " ".join(TweetTokenizer().tokenize(text))


def detect_language(text):
    devanagari = len(re.findall(r"[\u0900-\u097f]", text))
    latin = len(re.findall(r"[a-zA-Z]", text))
    if devanagari and latin:
        return "Hindi + English"
    if devanagari:
        return "Hindi"
    words = set(re.findall(r"[a-z]+", text.lower()))
    if words & HINGLISH_WORDS:
        return "Hinglish"
    if latin:
        return "English"
    return "Unknown"