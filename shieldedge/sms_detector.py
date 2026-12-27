"""
SMS scam / smishing detector for ShieldEdge.

  * ML: TF-IDF (word 1-3-grams) + calibrated LinearSVC trained on the UCI SMS
    Spam Collection plus a small team-authored set of Indian messages.
  * Rules (explainable, conservative):
      - links inside the SMS are checked with the URL detector's offline
        domain checks (brand misuse, risky TLD, shortener, free hosting);
      - recognised transactional formats (OTP, debit/credit alerts, delivery,
        recharge confirmations) are not flagged unless they contain a risky
        link or a request to pay/share/call;
      - English + Hindi/Hinglish pressure phrases, UPI handles and callback
        numbers become plain-language signals.
  * Phone numbers are masked and links reduced to their hostname before they
    become signals (privacy + prompt-injection safety).
"""

import os
import re
import unicodedata


from shieldedge.model_store import load_model
from shieldedge.sanitize import mask_phone, safe_host
from shieldedge.url_detector import (APK_PATTERN, APK_SIGNAL, SHORTENER_DOMAINS, extract_url_features,
                                     impersonated_brand, official_brand)

URGENCY_KEYWORDS = [
    "suspended", "blocked", "block", "disconnected", "deactivated", "immediately", "24 hours", "24 hrs", "2 hours",
    "urgent", "expire", "expired", "last chance", "account hold", "on hold", "verify now", "action required",
    "final notice", "legal action", "arrest", "penalty", "will be cut", "tonight", "within 1 hour", "by mistake",
]
REWARD_KEYWORDS = [
    "lottery", "lucky draw", "winner", "congratulations", "won ", "you won", "prize", "reward points", "cashback",
    "free recharge", "gift card", "earn rs", "earn ", "per day", "daily payout", "guaranteed returns", "double your money",
    "loan approved", "instant loan", "work from home", "part time",
]
HINDI_KEYWORDS = [
    "band ho jayega", "band kar diya", "sim band", "account band", "khata band", "turant", "abhi karein", "abhi verify",
    "jaldi karo", "foran", "paisa bhejo", "paise transfer", "bhejo", "inaam", "aapne jeet", "jeet liya", "jeete",
    "lucky draw mein", "kyc update karo", "verify karo", "update karo", "confirm karo", "bijli band", "kat jayega",
    "otp share karo", "otp batao", "otp dena", "free mein", "badhai ho", "fine lagega", "lauta dunga",
]
AUTHORITY_KEYWORDS = [
    "sbi", "yono", "hdfc", "icici", "axis", "kotak", "rbi", "kyc", "pan", "aadhaar", "aadhar", "uidai", "trai", "dot ",
    "income tax", "gst", "electricity", "bijli", "phonepe", "paytm", "google pay", "jio", "airtel", "bsnl", "lic",
    "epfo", "pf ", "npci", "fastag", "pm kisan", "ayushman", "customs", "police", "cbi", "fedex", "dhl", "india post",
]
# Devanagari Hindi. Matched as substrings: vowel signs are not \w, so \b does not work inside Hindi words.
DEVANAGARI_PRESSURE = [
    "ब्लॉक", "बंद हो जाएगा", "बंद कर दिया जाएगा", "बंद होगा", "बंद हो जाएगी", "निलंबित", "तुरंत", "आज रात", "24 घंटे",
    "2 घंटे", "घंटे में", "अंतिम चेतावनी", "आख़िरी चेतावनी", "काट दिया जाएगा", "कट जाएगा", "गिरफ़्तार", "गिरफ्तार",
    "जुर्माना", "जुर्माने", "समाप्त हो जाएगा", "रुका हुआ", "वरना", "गलती से", "ग़लती से", "गैरकानूनी", "मनी लॉन्ड्रिंग",
    # Marathi
    "बंद होईल", "बंद केले जाईल", "बंद केला जाईल", "बंद केली जाईल", "कापली जाईल", "कापला जाईल", "कापले जाईल", "रद्द होईल",
    "त्वरित", "ताबडतोब", "आज रात्री", "24 तास", "अडकले आहे", "अडकला आहे", "कारवाई केली जाईल", "अटक", "चुकून",
]
DEVANAGARI_REWARD = [
    "इनाम", "लॉटरी", "लकी ड्रॉ", "बधाई हो", "जीते", "जीता", "जीत लिया", "कमाएँ", "कमाएं", "रोज़ कमाई", "कैशबैक",
    "मुफ़्त", "मुफ्त", "लोन मंज़ूर", "लोन मंजूर", "बोनस", "रिफ़ंड", "रिफंड", "सब्सिडी", "करोड़पति",
    "बक्षीस", "अभिनंदन", "जिंकल", "घरबसल्या", "रुपये कमवा", "पैसे कमवा", "कर्ज मंजूर", "अनुदान",  # Marathi
]
DEVANAGARI_AUTHORITY = [
    "बैंक", "आधार", "पैन", "केवाईसी", "बिजली", "दूरसंचार विभाग", "आयकर", "पुलिस", "सीबीआई", "कस्टम", "एसबीआई",
    "रिज़र्व बैंक", "बीमा", "फ़ास्टैग", "फास्टैग", "किसान", "सिम कार्ड",
    "बँक", "पॅन", "वीज", "महावितरण", "पोलिस", "पोलीस",  # Marathi
]
DEVANAGARI_REQUEST = [
    "कॉल करें", "संपर्क करें", "क्लिक करें", "भेजें", "भेज दें", "भेजिए", "अपडेट करें", "वेरिफाई करें", "दबाएँ", "दबाएं",
    "व्हाट्सऐप करें", "जुड़ें", "दावा करें", "डाउनलोड करें", "भरें", "बात करें", "रिचार्ज करें", "ऑर्डर करें", "शेयर करें",
    "कॉल करा", "फोन करा", "संपर्क करा", "क्लिक करा", "अपडेट करा", "पाठवा", "भरा", "माहिती द्या", "सांगा", "डाउनलोड करा",  # Marathi
    "इन्स्टॉल करा", "व्हॉट्सअॅप करा", "व्हॉट्सअ‍ॅप करा", "लिंक उघडा", "परत करा",
]
DEVANAGARI_PAYMENT_ASK = re.compile(r"(रुपये|रुपए|₹|पैसे).{0,40}(भेज|ट्रांसफर|वापस)|(भेज|ट्रांसफर).{0,30}(रुपये|रुपए|₹|@)|"
                                    r"(रुपये|रु\.|₹|पैसे).{0,40}(पाठवा|भरा|परत करा)|(पाठवा|भरा|परत करा).{0,30}(रुपये|₹|@)")  # Marathi
DEVANAGARI_TRANSACTIONAL = [
    re.compile(r"(खाते|कार्ड)\s*x+\d{2,4}.{0,60}(डेबिट|जमा|भुगतान)", re.I),
    re.compile(r"ओटीपी है.{0,60}साझा न करें|साझा न करें.{0,60}ओटीपी"),
    re.compile(r"रिचार्ज सफल|बुक हो गया है|भेज दिया गया है|कन्फ़र्म है|कन्फर्म है|स्वीकार हो गया है"),
    re.compile(r"खात्यातून.{0,60}(काढले|काढण्यात|वजा|डेबिट)|खात्यात.{0,60}जमा झाले|ओटीपी.{0,80}(सांगू|देऊ|शेअर करू) नका|बुक झाला आहे"),  # Marathi
]

VIDEO_CALL = re.compile(r"\b(video call|videocall|skype|zoom call|whatsapp call|stay on (the )?call|digital arrest)\b", re.I)
LAW_THREAT = re.compile(r"\b(police|cbi|ed officer|enforcement directorate|customs|cyber ?crime|narcotics|ncb|inspector|"
                        r"officer|fir|arrest|arrested|giraftari|giraftar|warrant|money laundering|hawala)\b|गिरफ़्तार|गिरफ्तार", re.I)
SECRECY = re.compile(r"\b(do not|don't|dont) (tell|inform|share this with) (anyone|anybody|your family)|kisi ko (mat|na) "
                     r"(batana|batao|batayein)|किसी को (मत|न) (बताना|बताएँ|बताएं)", re.I)
ADVISORY = re.compile(r"\b(never|nahi|kabhi nahi)\b.{0,60}\b(arrest|giraftar|ask|maang|call you|demand)", re.I)
ADVISORY_SOURCE = re.compile(r"\b1930\b|cybercrime\.gov\.in|sancharsaathi|advisory|cyber dost")
# Sender (TRAI DLT): genuine bank/government SMS come from registered headers such as VM-SBIINB or
# AD-HDFCBK (optionally with -S/-T/-P/-G); scams usually come from personal 10-digit mobile numbers.
SENDER_HEADER = re.compile(r"^(?:[A-Z]{2}-)?([A-Z0-9]{6})(?:-[STPG])?$")
SENDER_MOBILE = re.compile(r"^(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}$")
MOBILE_SENDER_SIGNAL = "Sent from a personal number but names {orgs}; banks and offices use registered sender IDs"  # < 120 chars
HEADER_MISMATCH_SIGNAL = "The sender ID {header} does not match {orgs}, the name used in the message"


def classify_sender(sender) -> tuple:
    """('header', core) for a registered-style header, ('mobile', digits) for a personal number, else ('', '')."""
    s = str(sender or "").strip().upper()
    m = SENDER_HEADER.match(s)
    if m and re.search(r"[A-Z]", m.group(1)):
        return "header", m.group(1)
    if SENDER_MOBILE.match(s):
        return "mobile", re.sub(r"\D", "", s)[-10:]
    return "", ""


UNEXPLAINED_SIGNAL = "The wording resembles known scam messages, but no specific warning sign was found"
ARREST_SIGNAL = "Threatens arrest by 'police' or 'CBI' over a video call; real officers never do this (digital arrest scam)"
SECRECY_SIGNAL = "Tells you to keep it secret from family, a classic pressure trick"

# "Scan this QR / enter your UPI PIN to receive your refund". A PIN or a QR scan only ever sends money.
_PAY = r"(upi pin|mpin|scan\b.{0,20}\bqr|qr\b.{0,20}\bscan|qr.{0,12}स्कैन|यूपीआई पिन)"
_GET = (r"((receive|get|claim|collect)\b.{0,25}(money|refund|cashback|amount|payment|prize|rs\.?\s*\d|₹)|"
        r"(paise|paisa|refund|cashback)\b.{0,12}\b(paane|pane|lene) ke liye|(पैसे|पैसा|रिफंड|रिफ़ंड|कैशबैक).{0,12}(पाने|लेने) के लिए)")
RECEIVE_TRICK = re.compile(_PAY + r".{0,50}" + _GET + "|" + _GET + r".{0,50}" + _PAY, re.I)
_NOT = r"(\b(never|not|no need|don't|dont|nahi|nahin|without)\b|नहीं|कभी)"
RECEIVE_DENIED = re.compile(_NOT + r".{0,60}" + _PAY + r".{0,60}" + _GET + "|" + _PAY + r".{0,30}" + _NOT + r".{0,50}" + _GET
                            + "|" + _GET + r".{0,50}" + _PAY + r".{0,30}" + _NOT, re.I)
RECEIVE_SIGNAL = "Says to scan a QR code or enter your UPI PIN to receive money; that only ever takes money out of your account"
# Things a message is about, not organisations that send it
NOT_SENDERS = ["electricity", "bijli", "police", "customs", "gst", "aadhaar", "aadhar", "fastag"]

REMOTE_ACCESS_APPS = re.compile(r"\b(anydesk|any desk|teamviewer|team viewer|quicksupport|quick support|rustdesk|"
                                r"airdroid|ammyy|supremo|alpemix)\b", re.I)
INSTALL_WORDS = re.compile(r"\b(install|download|share (the )?(\d+ digit )?code|open (the )?app)\b|इंस्टॉल|डाउनलोड", re.I)
REMOTE_SIGNAL = "Asks you to install a screen-sharing app ({app}); scammers use it to watch and control your phone"

REQUEST_PATTERNS = re.compile(
    r"\b(click|visit|call|whatsapp|send|pay|share|reply|press \d|download|register|claim|redeem|update|verify|join)\b", re.I)
TRANSACTIONAL_PATTERNS = [
    re.compile(r"\b(otp|one time password)\b.*\b(do not|don't|never) share\b", re.I),
    re.compile(r"\bis your (otp|verification code)\b", re.I),
    re.compile(r"\b(debited|credited|spent|withdrawn|paid)\b.*\b(a/c|acct|account|card)\s*(no\.?\s*)?x+\d{2,4}", re.I),
    re.compile(r"\b(a/c|card)\s*x+\d{2,4}\b.*\b(debited|credited|spent|withdrawn)\b", re.I),
    re.compile(r"\b(has been|is) (shipped|delivered|packed)|out for delivery\b", re.I),
    re.compile(r"\brecharge of rs\.?\s*[\d,]+ (is )?successful\b", re.I),
    re.compile(r"\bpnr\s*\d{10}\b", re.I),
    re.compile(r"\bbooking (no\.?|id)?\s*\d+.*confirmed\b", re.I),
]
PAYMENT_ASK = re.compile(r"\b(send|return|transfer|pay|bhejo|bhej (?:de|do|dena|dein|dijiye))\b.*(@\w+|rs\.?\s*\d|₹)", re.I)

UPI_PATTERN = re.compile(r"[\w.\-]+@(ok[a-z]+|upi|ybl|axl|paytm|ibl|apl|icici|sbi|hdfcbank|pthdfc|ptaxis|ptsbi|ptyes)\b", re.I)
URL_PATTERN = re.compile(r"(https?://\S+|www\.\S+|\b[a-z0-9\-]+(\.[a-z0-9\-]+)*\.(com|in|xyz|top|online|site|click|icu|vip|"
                         r"shop|store|live|info|sbs|cfd|cyou|win|link|me|ly|gy|co|app|io)(/\S*)?)", re.I)
PHONE_PATTERN = re.compile(r"(?<!\d)(?:\+?91[\s\-]?)?[6-9]\d{9}(?!\d)")
# "account 7829456312", "Ref no. 9876543210": a reference that only looks like a mobile number
ACCOUNT_NUMBER = re.compile(r"\b(a/c|ac|acct|account|consumer|customer|card|loan|policy|pnr|order|ref|reference|bill|invoice|ticket|id)"
                            r"( (no|number|id))?[\s.:#\-]*[6-9]\d{9}(?!\d)", re.I)
# Official sites where anyone can post, chat or make a form: an official address proves nothing there
OPEN_PLATFORMS = ("whatsapp", "instagram", "facebook", "google", "microsoft")
SECRET_CODE = re.compile(r"\b(otp|pin|upi pin|cvv|password)\b|ओटीपी|पासवर्ड", re.I)
# A message that carries a one-time code. The Android app warns when one arrives during a call.
OTP_WORDS = re.compile(r"\b(otp|one[ -]?time (?:password|pin|passcode|code)|(?:verification|security|login|confirmation|"
                       r"registration|whatsapp|telegram) code|code is)\b|ओटीपी|कोड", re.I)
OTP_DIGITS = re.compile(r"(?<![\d.,/-])(?:\d{4,8}|\d{3}[ -]\d{3})(?![\d/-]|[.,]\d)")
SAFE_SENDER_NUMBERS = re.compile(r"\b(1800[\d\-]{6,8}|1930|1947|1909|5676\d{3})\b")


def _has_word(keyword: str, lower: str) -> bool:
    """Short Latin keywords must be whole words ('lic' is not in 'police', 'pan' is not in 'company')."""
    k = keyword.strip()
    if len(k) <= 4 and k.isascii():
        return re.search(rf"(?<![a-z]){re.escape(k)}(?![a-z])", lower) is not None
    return keyword in lower


SHORT_CHAT_WORDS = 4
MASKED = re.compile(r"<[A-Z_]+>")  # datasets and anonymised messages have <URL> or <PHONE_NUMBER> where the real one was

# The model was trained on Latin and Devanagari text. In any other script every letter is new to it and it calls
# even "I'll be home at six" a scam, so its score is not used there (see predict).
READ_SCRIPT = re.compile("[A-Za-z\u0900-\u097F]")
UNREAD_SCRIPT = re.compile("[\u0600-\u06FF\u0980-\u0DFF\u1C50-\u1C7F\uABC0-\uABFF]")  # Urdu; Bengali to Malayalam; Santali; Manipuri


def unread_script(text: str) -> bool:
    """Mostly written in a script the model cannot read (links do not count)."""
    rest = URL_PATTERN.sub(" ", text)
    return len(UNREAD_SCRIPT.findall(rest)) > len(READ_SCRIPT.findall(rest))


def has_devanagari(text: str) -> bool:
    return any("ऀ" <= c <= "ॿ" and c not in "।॥" for c in text)  # Bengali, Punjabi and Odia use these full stops too


# Placeholders used by the text model. The smishing corpus ships with links and numbers already
# masked (<URL>, <PHONE_NUMBER>, ...); masking every message the same way keeps training and
# inference consistent and makes the model learn message patterns, not specific domains or numbers.
# (The rule layer still inspects the real links in the raw text.)
_MASK_TOKENS = {"<URL>": " xurlx ", "<PHONE_NUMBER>": " xphonex ", "<EMAIL_ADDRESS>": " xemailx ", "<NUMBER>": " xnumx "}
_M_EMAIL = re.compile(r"\b[\w.\-]+@[\w\-]+\.[\w.]+\b")
_M_URL = re.compile(r"(https?://\S+|www\.\S+|\b[a-z0-9\-]+(\.[a-z0-9\-]+)*\.(com|in|net|org|xyz|top|co|uk|info|ly|me|io|"
                    r"biz|online|site|shop|click|link)(/\S*)?)", re.I)
_M_PHONE = re.compile(r"\+?\d[\d\s\-]{8,}\d")
_M_NUM = re.compile(r"\b\d{5,}\b")


_INVISIBLE = re.compile(r"[\u00ad\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_JOINER = re.compile(r"(?<![\u0900-\u097F])[\u200c\u200d]|[\u200c\u200d](?![\u0900-\u097F])")
_LOOKALIKE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_SKIP_TOKEN = re.compile(r"://|www\.|@[\w\-]+\.[a-z]|\.[a-z]{2,}\b|^[Xx*]+\d+$", re.I)  # links, e-mails, XX4521


_WA_MARK = re.compile(r"(?<![\w*_~])[*_~]+(?=[^\s*_~])|(?<=[^\s*_~])[*_~]+(?![\w*_~])")  # *bold* _italic_ ~strike~
_FORWARDED = re.compile(r"^\s*forwarded( many times)?\s*$", re.I | re.M)


def _drop_symbols(text: str) -> str:
    """Remove emoji and other pictographs (Unicode 'So' symbols, variation selectors); keep currency like ₹."""
    return "".join(" " if unicodedata.category(ch) == "So" else ch for ch in text if ch not in "\ufe0e\ufe0f")


def clean_text(text: str) -> str:
    """Unicode NFKC, removal of invisible characters scammers insert to split words, and of WhatsApp
    formatting (*bold*, _italic_, ~strike~, emoji, 'Forwarded' labels) that splits the phrases the rules read.

    Zero-width joiners are kept next to Devanagari, where they shape conjuncts. Underscores inside words
    (Telegram handles, links) are kept."""
    text = unicodedata.normalize("NFKC", str(text))
    text = _JOINER.sub("", _INVISIBLE.sub("", text))
    text = _FORWARDED.sub("", _WA_MARK.sub("", _drop_symbols(text)))
    return re.sub(r"[ \t]{2,}", " ", text).strip()


def unlookalike(text: str) -> str:
    """Map digits/symbols used as letters back inside letter words (bl0cked -> blocked).

    Only tokens that are mostly letters are touched; numbers, amounts, masked accounts (XX4521),
    links, e-mails and UPI IDs are left as they are."""
    def fix(tok):
        if _SKIP_TOKEN.search(tok) or UPI_PATTERN.search(tok):
            return tok
        core = tok.strip(".,!?;:()\"'")
        if not re.fullmatch(r"[A-Za-z0-9@$]+", core or "-"):
            return tok
        letters = sum(c.isalpha() for c in core)
        odd = sum(c in "013457@$" for c in core)
        if letters < 2 or odd == 0 or odd >= letters or any(c.isdigit() and c not in "013457" for c in core):
            return tok
        return tok.replace(core, core.translate(_LOOKALIKE))
    return " ".join(fix(t) for t in text.split(" "))


def mask_for_model(text: str) -> str:
    """Replace links, e-mails, phone numbers and long numbers with placeholder words."""
    text = str(text)
    for k, v in _MASK_TOKENS.items():
        text = text.replace(k, v)
    text = _M_EMAIL.sub(" xemailx ", text)
    text = _M_URL.sub(" xurlx ", text)
    text = _M_PHONE.sub(" xphonex ", text)
    return _M_NUM.sub(" xnumx ", text)


def preprocess_text(text: str, mask: bool = True) -> str:
    """Mask links/numbers, lower-case, keep Devanagari and the rupee sign (used for training and inference).

    mask=False reproduces the preprocessing of models trained before masking was added."""
    text = (mask_for_model(text) if mask else str(text)).lower()
    text = re.sub(r"[^\w\s?!₹.,\-:/@ऀ-ॿ]", " ", text)
    return text.strip()


def analyse_links(text: str, url_model: bool = True) -> list:
    """Return [(host, risk_reason or None)] for every link-like token in the SMS.

    url_model=False skips the trained URL model, as on the phone away from home."""
    out = []
    for m in URL_PATTERN.finditer(text):
        token = m.group(0).rstrip(".,)")
        if "@" in token:  # part of a UPI id / e-mail
            continue
        host = safe_host(token)
        if not host or "." not in host:
            continue
        if official_brand(host):
            out.append((host, None))
            continue
        f = extract_url_features(token)
        brand = impersonated_brand(host)
        if brand:
            reason = f"pretends to be {brand.upper()} but is not an official {brand.upper()} website"
        elif host in SHORTENER_DOMAINS or host.startswith("t.me"):
            reason = "is a shortened or chat-group link that hides where it goes"
        elif f["suspicious_tld"]:
            reason = "uses a cheap domain ending common in scams"
        elif f["free_hosting"]:
            reason = "is hosted on a free website platform"
        elif f["has_ip"]:
            reason = "is a raw IP address"
        else:
            # Unknown but clean-looking domains (wipro.com, tatapower.com, zoom.us) are common in genuine
            # messages: only call them risky when the URL model itself finds the link suspicious.
            reason = "is not a known official website" if url_model and _url_suspicious(token) else "WEAK:is not a known official website"
        out.append((host, reason))
    return out


_URL_MODEL = None


def _url_suspicious(token: str) -> bool:
    global _URL_MODEL
    if _URL_MODEL is None:
        from shieldedge.url_detector import URLDetector
        _URL_MODEL = URLDetector(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                              "models", "url_model.joblib"))
    if _URL_MODEL.bundle is None:
        return True  # no URL model: keep the old, cautious behaviour
    try:
        return _URL_MODEL.predict(token if "://" in token else "https://" + token)["verdict"] != "SAFE"
    except Exception:
        return True  # fail safe: keep the old, cautious behaviour


class SMSDetector:
    def __init__(self, model_path: str = None, url_model: bool = True):
        self.url_model = url_model
        self.pipeline = None
        self.t_scam, self.t_susp = 0.80, 0.50
        self.mask_links = False
        if model_path and os.path.exists(model_path):
            obj = load_model(model_path)
            if isinstance(obj, dict):
                self.pipeline = obj["pipeline"]
                self.t_scam = obj.get("threshold_scam", self.t_scam)
                self.t_susp = obj.get("threshold_suspicious", self.t_susp)
                self.mask_links = obj.get("mask_links", False)
            else:
                self.pipeline = obj

    def analyse(self, text: str) -> dict:
        text = clean_text(text)
        view = unlookalike(text)  # keyword view: look-alike digits mapped back to letters
        lower = view.lower()
        links = analyse_links(text, self.url_model)
        phones = PHONE_PATTERN.findall(ACCOUNT_NUMBER.sub(" ", text))
        a = {
            "urgency": [w.strip() for w in URGENCY_KEYWORDS if w in lower],
            "reward": [w.strip() for w in REWARD_KEYWORDS if w in lower],
            "hindi": [w for w in HINDI_KEYWORDS + DEVANAGARI_PRESSURE + DEVANAGARI_REWARD if w in lower],
            "authority": sorted({w.strip() for w in AUTHORITY_KEYWORDS + DEVANAGARI_AUTHORITY if _has_word(w, lower)}),
            "links": links,
            "risky_links": [(h, r) for h, r in links if r and not r.startswith("WEAK:")],
            # Every link goes to the organisation's own site (a link with "@" may hide another one)
            "official_links": bool(links) and all(r is None and official_brand(h) not in OPEN_PLATFORMS for h, r in links)
                              and not any("@" in m.group(0) for m in URL_PATTERN.finditer(text)),
            "upi": bool(UPI_PATTERN.search(text)),
            "phones": phones,
            "request": bool(REQUEST_PATTERNS.search(view)) or any(w in view for w in DEVANAGARI_REQUEST),
            "payment_ask": bool(PAYMENT_ASK.search(view) or DEVANAGARI_PAYMENT_ASK.search(view)),
            "transactional": any(p.search(view) for p in TRANSACTIONAL_PATTERNS + DEVANAGARI_TRANSACTIONAL),
            "devanagari": has_devanagari(text),
            "digital_arrest": bool(VIDEO_CALL.search(view) and LAW_THREAT.search(view)),
            "secrecy": bool(SECRECY.search(view)),
            "advisory": bool(ADVISORY.search(view)) and bool(ADVISORY_SOURCE.search(lower)) or bool(RECEIVE_DENIED.search(view)),
            "receive_trick": bool(RECEIVE_TRICK.search(view)) and not RECEIVE_DENIED.search(view),
            "apk": bool(APK_PATTERN.search(text)),
            "remote_app": (REMOTE_ACCESS_APPS.search(view).group(1) if REMOTE_ACCESS_APPS.search(view)
                           and INSTALL_WORDS.search(view) else ""),
        }
        # A clean-looking unknown domain is only risky next to a money lure (prize, payment ask, UPI ID);
        # genuine job offers and bill reminders often link to such domains.
        if a["reward"] or a["payment_ask"] or a["upi"]:
            a["risky_links"] += [(h, r[5:]) for h, r in links if r and r.startswith("WEAK:")]
        return a

    @staticmethod
    def signals_from(a: dict) -> list:
        s = []
        if a["urgency"]:
            s.append(f"Pressure or threat words: {', '.join(a['urgency'][:3])}")
        if a["reward"]:
            s.append(f"Promises money, prizes or easy income: {', '.join(a['reward'][:3])}")
        if a["hindi"]:
            s.append(f"Hindi/Hinglish pressure phrases: {', '.join(a['hindi'][:3])}")
        if a["authority"]:
            s.append(f"Uses the name of a trusted organisation: {', '.join(x.upper() for x in a['authority'][:3])}")
        for host, reason in a["risky_links"][:2]:
            s.append(f"Contains a link to {host}, which {reason}")
        if a["upi"]:
            s.append("Asks for money to a UPI ID")
        elif a["payment_ask"]:
            s.append("Asks you to send or pay money")
        if a["phones"] and not a["links"]:
            s.append(f"Asks you to contact a private mobile number ({mask_phone(a['phones'][0])})")
        if a["devanagari"]:
            s.append("Written in Devanagari script")
        if a["digital_arrest"] and not a["advisory"]:
            s.insert(0, ARREST_SIGNAL)
        if a["secrecy"]:
            s.append(SECRECY_SIGNAL)
        if a["apk"]:
            s.insert(0, APK_SIGNAL)
        if a["receive_trick"]:
            s.insert(0, RECEIVE_SIGNAL)
        if a["remote_app"]:
            s.insert(0, REMOTE_SIGNAL.format(app=a["remote_app"].title().replace(" ", "")))
        return s

    def predict(self, text: str, sender: str = None) -> dict:
        a = self.analyse(text)
        signals = self.signals_from(a)

        if self.pipeline is not None:
            p = float(self.pipeline.predict_proba([preprocess_text(unlookalike(clean_text(text)), self.mask_links)])[0][1])
        else:
            p = min(0.95, 0.05 + 0.2 * len(signals))
        unread = unread_script(clean_text(text))
        if unread:  # only signs that work in any language: a fake link, or a private number next to an organisation's name
            p = min(p, self.t_susp - 0.01)
            if a["risky_links"] or (a["phones"] and not a["links"] and a["authority"]):
                p = self.t_susp

        pressure = bool(a["urgency"] or a["reward"] or a["hindi"])
        contact_channel = bool(a["risky_links"] or a["upi"] or (a["phones"] and not a["links"]))

        # The model alone is not enough for two kinds of message; they need at least one of the signs the rules know:
        # Devanagari, where it has seen few family chats and flags "the plumber's number is ...", and a few words
        # like "hello", which it knows mostly as the opening of wrong-number scams.
        signs = pressure or a["authority"] or a["request"] or a["payment_ask"] or a["upi"] or a["links"]
        if not signs and (a["devanagari"] or not a["phones"] and not MASKED.search(text)
                          and len(clean_text(text).split()) <= SHORT_CHAT_WORDS):
            p = min(p, self.t_susp - 0.01)

        # Rule layer (each rule is explainable to the user)
        never_genuine = a["apk"] or a["remote_app"] or a["receive_trick"]
        if never_genuine:
            p = max(p, self.t_scam)  # app files, screen-sharing requests and "enter your PIN to receive money"
        if a["digital_arrest"] and not a["advisory"]:
            p = max(p, self.t_scam)  # no real officer arrests or questions anyone over a video call
        elif a["secrecy"] and (pressure or a["authority"]):
            p = max(p, self.t_susp)
        if a["advisory"] and not (a["risky_links"] or a["payment_ask"] or a["upi"] or never_genuine
                                  or (a["phones"] and not a["links"])):
            p = min(p, self.t_susp - 0.01)  # official safety advice ("police never arrest on video calls, call 1930")
            signals = []
        if a["risky_links"] and (pressure or a["authority"] or a["request"]):
            p = max(p, self.t_scam)
        elif contact_channel and pressure and (a["authority"] or a["request"] or a["payment_ask"]):
            p = max(p, self.t_scam)
        elif a["payment_ask"] and pressure:
            p = max(p, self.t_susp)
        if (a["transactional"] and not a["risky_links"] and not a["payment_ask"] and not (a["phones"] and pressure)
                and not never_genuine):
            p = min(p, self.t_susp - 0.01)  # genuine-looking bank/OTP/delivery message
            signals = [x for x in signals if not x.startswith("Uses the name of a trusted")]

        if a["official_links"] and not (a["upi"] or a["phones"] or never_genuine or a["digital_arrest"]
                                        or a["secrecy"] or SECRET_CODE.search(unlookalike(clean_text(text)))):
            p = min(p, self.t_susp - 0.01)  # the only way to act on it is the organisation's own website

        # Sender check (only when the sender is known, e.g. typed on the family page or --sender)
        kind, core = classify_sender(sender)
        orgs = [o for o in a["authority"] if o.isascii() and o.isalpha() and len(o) >= 3 and o not in ("kyc", "pan")]
        wants = bool(pressure or a["request"] or a["payment_ask"] or contact_channel or never_genuine)
        if kind == "header" or not wants:  # nobody signs as "electricity"; family also writes "paid the electricity bill"
            orgs = [o for o in orgs if o not in NOT_SENDERS]
        if kind == "mobile" and orgs:
            p = max(p, self.t_scam if wants else self.t_susp)
            signals.insert(0, MOBILE_SENDER_SIGNAL.format(orgs=", ".join(x.upper() for x in orgs[:2])))
        elif kind == "header" and orgs:
            if any(o[:4] in core.lower() for o in orgs):
                if not (a["risky_links"] or a["payment_ask"] or never_genuine or a["digital_arrest"]):
                    p = min(p, self.t_susp - 0.01)  # registered header of the organisation it names
                    signals = [x for x in signals if not x.startswith("Uses the name of a trusted")]
            else:
                p = max(p, self.t_susp)
                signals.insert(0, HEADER_MISMATCH_SIGNAL.format(header=core, orgs=", ".join(x.upper() for x in orgs[:2])))

        if p >= self.t_scam and not [x for x in signals if x != "Written in Devanagari script"]:
            # A red SCAM needs at least one reason the user can see. Model-only alarms are mostly look-alike
            # chats ("please call me back"): say we are not certain instead (still a warning).
            p = self.t_scam - 1e-3
            signals = [UNEXPLAINED_SIGNAL] + signals
        if p >= self.t_scam:
            verdict = "SCAM"
        elif p >= self.t_susp:
            verdict = "SUSPICIOUS"
        else:
            verdict = "SAFE"
        if verdict == "SAFE":
            signals = [x for x in signals if x.startswith("Contains a link")] or []

        return {
            "input_type": "SMS",
            "input": text,
            "verdict": verdict,
            "score": round(p, 4),
            "confidence": round(p if verdict != "SAFE" else 1.0 - p, 3),
            "signals": signals,
            "unread": unread,  # nothing found, but the words themselves were not checked
        }
