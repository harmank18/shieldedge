"""
Hindi and Hinglish advisories for ShieldEdge.

Why this is a fixed, vetted layer and not Llama:
Llama 3.2 1B-Instruct (INT4, ExecuTorch) was asked to explain verdicts in Hindi
and in Hinglish, and to translate its own validated English explanations.
The output was fluent-looking but empty or repetitive, and in one translation
it told the user to "call the private phone number" - the opposite of the
advice (experiments/hindi_llm_probe on the harman-experiments branch). So the
model never writes text the user reads in Hindi/Hinglish: the explanation is
built from the detector signals with the translation table below, and the
remediation steps are reviewed translations of the English playbook.

Signals that the table does not recognise are kept in English rather than
guessed, so a new detector signal can never be mistranslated.
"""

import re

from shieldedge.advisory_playbook import REMEDIATION, needs_app_step

LANGS = ("en", "hi", "hinglish")

VERDICT_WORDS = {
    "hi": {"PHISHING": "फ़िशिंग (नकली लिंक)", "SCAM": "धोखाधड़ी (स्कैम)", "ANOMALY": "असामान्य (संदिग्ध गतिविधि)",
           "SUSPICIOUS": "संदिग्ध", "SAFE": "सुरक्षित"},
    "hinglish": {"PHISHING": "phishing (nakli link)", "SCAM": "scam (dhokhadhadi)",
                 "ANOMALY": "anomaly (asaamaanya activity)", "SUSPICIOUS": "suspicious (shakki)", "SAFE": "safe"},
}

# (English signal pattern, Hindi, Hinglish). Patterns must match the whole signal;
# {1}, {2} are the captured groups (hosts, numbers, words), copied unchanged.
_SIGNALS = [
    # URL detector
    (r"Uses plain HTTP, so the connection is not encrypted",
     "सादा HTTP इस्तेमाल करता है, इसलिए कनेक्शन एन्क्रिप्टेड नहीं है",
     "Plain HTTP use karta hai, isliye connection encrypted nahi hai"),
    (r"Uses a raw IP address instead of a website name",
     "वेबसाइट के नाम की जगह सीधा IP पता इस्तेमाल करता है",
     "Website ke naam ki jagah seedha IP address use karta hai"),
    (r"Uses the name '(.+?)' but (\S+) is not an official \1 website",
     "'{1}' का नाम इस्तेमाल करता है, लेकिन {2} {1} की आधिकारिक वेबसाइट नहीं है",
     "'{1}' ka naam use karta hai, lekin {2} {1} ki official website nahi hai"),
    (r"Uses a cheap domain ending \((\.\S+)\) that is common in scams",
     "सस्ता डोमेन ({1}) इस्तेमाल करता है, जो धोखाधड़ी में आम है",
     "Sasta domain ending ({1}) use karta hai, jo scams mein common hai"),
    (r"Hosted on a free website-builder or file-sharing platform that anyone can use",
     "मुफ़्त वेबसाइट-बिल्डर या फ़ाइल-शेयरिंग प्लेटफ़ॉर्म पर है, जिसे कोई भी इस्तेमाल कर सकता है",
     "Free website-builder ya file-sharing platform par hai, jise koi bhi use kar sakta hai"),
    (r"Shortened link that hides the real destination",
     "छोटा किया गया लिंक, जो असली मंज़िल छिपाता है",
     "Short kiya gaya link, jo asli destination chhupata hai"),
    (r"Contains an @ sign, a trick used to hide the real website",
     "इसमें @ का निशान है, जो असली वेबसाइट छिपाने की चाल है",
     "Ismein @ ka sign hai, jo asli website chhupane ki chaal hai"),
    (r"Uses special look-alike characters in the website name",
     "वेबसाइट के नाम में मिलते-जुलते ख़ास अक्षर इस्तेमाल करता है",
     "Website ke naam mein milte-julte special characters use karta hai"),
    (r"Website name is made of several hyphenated words, typical of fake sites",
     "वेबसाइट का नाम कई हाइफ़न (-) वाले शब्दों से बना है, जैसा नकली साइटों में होता है",
     "Website ka naam kai hyphen (-) wale shabdon se bana hai, jaisa nakli sites mein hota hai"),
    (r"Website name swaps letters for look-alike numbers \(e\.g\. 0 for o\)",
     "वेबसाइट के नाम में अक्षरों की जगह मिलते-जुलते अंक हैं (जैसे o की जगह 0)",
     "Website ke naam mein letters ki jagah milte-julte numbers hain (jaise o ki jagah 0)"),
    (r"Long chain of sub-domains that can disguise the real website",
     "सब-डोमेन की लंबी कड़ी, जो असली वेबसाइट को छिपा सकती है",
     "Sub-domains ki lambi chain, jo asli website ko chhupa sakti hai"),
    (r"Address contains words like login, verify, KYC or update",
     "पते में login, verify, KYC या update जैसे शब्द हैं",
     "Address mein login, verify, KYC ya update jaise words hain"),
    (r"Unusually long address", "असामान्य रूप से लंबा पता", "Bahut lamba address"),
    (r"Official (.+) domain", "{1} का आधिकारिक डोमेन", "{1} ka official domain"),
    # SMS detector
    (r"Pressure or threat words: (.+)", "दबाव या धमकी वाले शब्द: {1}", "Dabaav ya dhamki wale words: {1}"),
    (r"Promises money, prizes or easy income: (.+)",
     "पैसे, इनाम या आसान कमाई का वादा: {1}", "Paise, inaam ya aasaan kamaai ka vaada: {1}"),
    (r"Hindi/Hinglish pressure phrases: (.+)",
     "हिंदी/हिंग्लिश में दबाव वाले वाक्यांश: {1}", "Hindi/Hinglish mein dabaav wale phrases: {1}"),
    (r"Uses the name of a trusted organisation: (.+)",
     "भरोसेमंद संस्था का नाम इस्तेमाल करता है: {1}", "Bharosemand sanstha ka naam use karta hai: {1}"),
    (r"Contains a link to (\S+), which pretends to be (\S+) but is not an official \2 website",
     "इसमें {1} का लिंक है, जो {2} होने का दिखावा करता है, पर {2} की आधिकारिक वेबसाइट नहीं है",
     "Ismein {1} ka link hai, jo {2} hone ka dikhava karta hai, par {2} ki official website nahi hai"),
    (r"Contains a link to (\S+), which is a shortened or chat-group link that hides where it goes",
     "इसमें {1} का लिंक है, जो छोटा या चैट-ग्रुप लिंक है और छिपाता है कि वह कहाँ ले जाता है",
     "Ismein {1} ka link hai, jo short ya chat-group link hai aur chhupata hai ki kahan le jaata hai"),
    (r"Contains a link to (\S+), which uses a cheap domain ending common in scams",
     "इसमें {1} का लिंक है, जो धोखाधड़ी में आम सस्ता डोमेन इस्तेमाल करता है",
     "Ismein {1} ka link hai, jo scams mein common sasta domain use karta hai"),
    (r"Contains a link to (\S+), which is hosted on a free website platform",
     "इसमें {1} का लिंक है, जो मुफ़्त वेबसाइट प्लेटफ़ॉर्म पर है",
     "Ismein {1} ka link hai, jo free website platform par hai"),
    (r"Contains a link to (\S+), which is a raw IP address",
     "इसमें {1} का लिंक है, जो सीधा IP पता है", "Ismein {1} ka link hai, jo seedha IP address hai"),
    (r"Contains a link to (\S+), which is not a known official website",
     "इसमें {1} का लिंक है, जो कोई जानी-पहचानी आधिकारिक वेबसाइट नहीं है",
     "Ismein {1} ka link hai, jo koi jaani-pehchaani official website nahi hai"),
    (r"Asks for money to a UPI ID", "UPI ID पर पैसे माँगता है", "UPI ID par paise maangta hai"),
    (r"Asks you to send or pay money", "आपसे पैसे भेजने या भरने को कहता है", "Aapse paise bhejne ya bharne ko kehta hai"),
    (r"Asks you to contact a private mobile number \((\S+)\)",
     "आपसे एक निजी मोबाइल नंबर ({1}) पर संपर्क करने को कहता है",
     "Aapse ek private mobile number ({1}) par contact karne ko kehta hai"),
    (r"Written in Devanagari script", "देवनागरी लिपि में लिखा है", "Devanagari lipi mein likha hai"),
    (r"Threatens arrest by 'police' or 'CBI' over a video call; real officers never do this \(digital arrest scam\)",
     "वीडियो कॉल पर 'पुलिस' या 'CBI' से गिरफ़्तारी की धमकी देता है; असली अधिकारी ऐसा कभी नहीं करते (डिजिटल अरेस्ट धोखाधड़ी)",
     "Video call par 'police' ya 'CBI' se giraftari ki dhamki deta hai; asli officer aisa kabhi nahi karte (digital arrest scam)"),
    (r"Says to scan a QR code or enter your UPI PIN to receive money; that only ever takes money out of your account",
     "पैसे पाने के लिए QR स्कैन करने या UPI PIN डालने को कहता है; इससे आपके खाते से पैसे सिर्फ़ जाते हैं, आते नहीं",
     "Paise paane ke liye QR scan karne ya UPI PIN daalne ko kehta hai; isse aapke khaate se paise sirf jaate hain, aate nahi"),
    (r"Tells you to keep it secret from family, a classic pressure trick",
     "परिवार से बात छिपाने को कहता है, दबाव डालने की पुरानी चाल", "Family se baat chhupane ko kehta hai, dabaav daalne ki purani chaal"),
    (r"ShieldEdge blocked (\S+), looked up by a device on your network \((\S+)\)",
     "ShieldEdge ने {1} को रोक दिया, जिसे आपके नेटवर्क के एक डिवाइस ({2}) ने खोलने की कोशिश की",
     "ShieldEdge ne {1} ko rok diya, jise aapke network ke ek device ({2}) ne kholne ki koshish ki"),
    (r"A device on your network \((\S+)\) looked up (\S+)",
     "आपके नेटवर्क के एक डिवाइस ({1}) ने {2} खोला", "Aapke network ke ek device ({1}) ne {2} khola"),
    (r"Sent from a personal number but names (.+); banks and offices use registered sender IDs",
     "निजी मोबाइल नंबर से भेजा गया है, पर {1} का नाम लेता है; बैंक और सरकारी दफ़्तर रजिस्टर्ड सेंडर ID से SMS भेजते हैं",
     "Personal mobile number se bheja gaya hai, par {1} ka naam leta hai; bank aur sarkari daftar registered sender ID se SMS bhejte hain"),
    (r"The sender ID (\S+) does not match (.+), the name used in the message",
     "सेंडर ID {1} संदेश में लिखे नाम {2} से मेल नहीं खाती", "Sender ID {1} message mein likhe naam {2} se match nahi karti"),
    (r"The wording resembles known scam messages, but no specific warning sign was found",
     "इसके शब्द जाने-पहचाने धोखाधड़ी वाले संदेशों जैसे हैं, पर कोई साफ़ चेतावनी संकेत नहीं मिला",
     "Iske shabd jaane-pehchaane scam messages jaise hain, par koi saaf warning sign nahi mila"),
    (r"Contains a phone number that this household reported as a scam before",
     "इसमें एक फ़ोन नंबर है जिसे इस घर ने पहले धोखाधड़ी बताया था", "Ismein ek phone number hai jise is ghar ne pehle scam bataya tha"),
    (r"Contains a UPI ID that this household reported as a scam before",
     "इसमें एक UPI ID है जिसे इस घर ने पहले धोखाधड़ी बताया था", "Ismein ek UPI ID hai jise is ghar ne pehle scam bataya tha"),
    (r"Contains a link that this household reported as a scam before",
     "इसमें एक लिंक है जिसे इस घर ने पहले धोखाधड़ी बताया था", "Ismein ek link hai jise is ghar ne pehle scam bataya tha"),
    # App installs (SMS and URL)
    (r"Asks you to install an app file \(\.apk\) from outside the Play Store; it can read your OTPs and take over your phone",
     "Play Store के बाहर से ऐप फ़ाइल (.apk) इंस्टॉल करने को कहता है; ऐसा ऐप आपके OTP पढ़ सकता है और फ़ोन पर कब्ज़ा कर सकता है",
     "Play Store ke bahar se app file (.apk) install karne ko kehta hai; aisa app aapke OTP padh sakta hai aur phone par kabza kar sakta hai"),
    (r"Asks you to install a screen-sharing app \((\S+)\); scammers use it to watch and control your phone",
     "स्क्रीन-शेयरिंग ऐप ({1}) इंस्टॉल करने को कहता है; धोखेबाज़ इससे आपका फ़ोन देखते और चलाते हैं",
     "Screen-sharing app ({1}) install karne ko kehta hai; scammers isse aapka phone dekhte aur chalate hain"),
    # UPI QR codes
    (r"This QR code makes a payment of Rs (\S+) to (.+)",
     "यह QR कोड {2} को {1} रुपये का भुगतान करता है", "Yeh QR code {2} ko Rs {1} ka payment karta hai"),
    (r"This QR code makes a payment to (.+)", "यह QR कोड {1} को भुगतान करता है", "Yeh QR code {1} ko payment karta hai"),
    (r"Its note says '(.*)', as if you would receive money; scanning a QR never gives you money",
     "इसके नोट में लिखा है '{1}', जैसे आपको पैसे मिलेंगे; QR स्कैन करने से कभी पैसे नहीं मिलते",
     "Iske note mein likha hai '{1}', jaise aapko paise milenge; QR scan karne se kabhi paise nahi milte"),
    (r"The amount is already filled in, a common trick to rush the payment",
     "रकम पहले से भरी हुई है, जल्दी भुगतान करवाने की आम चाल", "Amount pehle se bhara hua hai, jaldi payment karwane ki aam chaal"),
    (r"The payee name claims an organisation but the UPI ID (\S+) looks personal",
     "पाने वाले का नाम किसी संस्था का बताया गया है, पर UPI ID {1} निजी लगती है",
     "Paane wale ka naam kisi sanstha ka bataya gaya hai, par UPI ID {1} personal lagti hai"),
    (r"Unusual UPI request type '(.*)'", "असामान्य UPI अनुरोध '{1}'", "Unusual UPI request '{1}'"),
    # Network detector
    (r"Connects to port (\d+), often used by (.+) tools",
     "पोर्ट {1} से जुड़ता है, जिसे अक्सर {2} टूल इस्तेमाल करते हैं",
     "Port {1} se judta hai, jise aksar {2} tools use karte hain"),
    (r"Very short connection that was reset immediately, typical of port scanning",
     "बहुत छोटा कनेक्शन जो तुरंत रीसेट हो गया, जैसा पोर्ट स्कैनिंग में होता है",
     "Bahut chhota connection jo turant reset ho gaya, jaisa port scanning mein hota hai"),
    (r"Extremely high packet rate \((.+) packets/s\)",
     "बहुत ज़्यादा पैकेट दर ({1} पैकेट/सेकंड)", "Bahut zyada packet rate ({1} packets/sec)"),
    (r"Large upload from this device \((.+) MB\)", "इस डिवाइस से बड़ा अपलोड ({1} MB)", "Is device se bada upload ({1} MB)"),
    (r"Traffic pattern is more unusual than (.+)% of normal flows",
     "ट्रैफ़िक का पैटर्न {1}% सामान्य कनेक्शनों से ज़्यादा असामान्य है",
     "Traffic pattern {1}% normal flows se zyada unusual hai"),
    (r"One device \((\S+)\) tried (\d+) different ports on (\S+) within (\d+) s, typical of a port scan",
     "एक डिवाइस ({1}) ने {4} सेकंड में {3} पर {2} अलग-अलग पोर्ट आज़माए, जैसा पोर्ट स्कैन में होता है",
     "Ek device ({1}) ne {4} second mein {3} par {2} alag-alag ports try kiye, jaisa port scan mein hota hai"),
    (r"One device \((\S+)\) tried port (\d+) on (\d+) different devices within (\d+) s, typical of a network sweep",
     "एक डिवाइस ({1}) ने {4} सेकंड में {3} अलग-अलग डिवाइस पर पोर्ट {2} आज़माया, जैसा नेटवर्क स्वीप में होता है",
     "Ek device ({1}) ne {4} second mein {3} alag-alag devices par port {2} try kiya, jaisa network sweep mein hota hai"),
    (r"(\d+) of (\d+) of these connection attempts were refused or unanswered",
     "इन {2} कनेक्शन कोशिशों में से {1} ठुकरा दी गईं या उनका जवाब नहीं आया",
     "In {2} connection attempts mein se {1} reject hue ya unka jawab nahi aaya"),
    (r"Device (\S+) contacts (\S+) every (\d+) s like clockwork, new since the baseline",
     "डिवाइस {1} हर {3} सेकंड पर घड़ी की तरह {2} से संपर्क करता है, और यह बेसलाइन के बाद शुरू हुआ",
     "Device {1} har {3} second par ghadi ki tarah {2} se contact karta hai, aur yeh baseline ke baad shuru hua"),
    (r"Malware often calls its controller at a fixed interval",
     "मैलवेयर अक्सर तय समय पर अपने नियंत्रक से संपर्क करता है", "Malware aksar tay samay par apne controller se contact karta hai"),
    (r"Only partial flow data was available \((\d+/\d+) features\)",
     "पूरा फ़्लो डेटा उपलब्ध नहीं था ({1} फ़ीचर)", "Poora flow data available nahi tha ({1} features)"),
]
_COMPILED = [(re.compile(p), hi, hg) for p, hi, hg in _SIGNALS]

TEMPLATE = {
    "hi": {
        "what": {"URL": "यह लिंक", "SMS": "यह SMS", "NETWORK_FLOW": "यह नेटवर्क कनेक्शन", "UPI_QR": "यह UPI QR कोड"},
        "what_obl": {"URL": "इस लिंक", "SMS": "इस SMS", "NETWORK_FLOW": "इस नेटवर्क कनेक्शन", "UPI_QR": "इस UPI QR कोड"},
        "why": {
            "URL": "ऐसे नकली लिंक बैंकिंग पासवर्ड, OTP और कार्ड की जानकारी चुराने के लिए बनाए जाते हैं।",
            "SMS": "धोखेबाज़ संदेश जल्दबाज़ी या इनाम का लालच देते हैं ताकि लोग बिना सोचे कदम उठा लें।",
            "NETWORK_FLOW": "ऐसा ट्रैफ़िक मैलवेयर, हैक हुए डिवाइस या आपके नेटवर्क की स्कैनिंग का संकेत हो सकता है।",
            "UPI_QR": "धोखेबाज़ भुगतान वाले QR कोड भेजते हैं और कहते हैं कि इन्हें स्कैन करने से आपको पैसे मिलेंगे।",
        },
        "suspicious": "{what} {verdict} लगता है ({conf} भरोसा), क्योंकि: {reasons}।",
        "flagged": "{what_obl} को {verdict} पाया गया ({conf} भरोसा), क्योंकि: {reasons}।",
        "no_signals": "मॉडल को इसका पूरा पैटर्न असामान्य लगा",
    },
    "hinglish": {
        "what": {"URL": "Yeh link", "SMS": "Yeh SMS", "NETWORK_FLOW": "Yeh network connection", "UPI_QR": "Yeh UPI QR code"},
        "what_obl": {"URL": "Is link", "SMS": "Is SMS", "NETWORK_FLOW": "Is network connection", "UPI_QR": "Is UPI QR code"},
        "why": {
            "URL": "Aise nakli links banking password, OTP aur card details churaane ke liye banaye jaate hain.",
            "SMS": "Scam messages jaldbaazi ya inaam ka laalach dete hain taaki log bina soche kadam utha lein.",
            "NETWORK_FLOW": "Aisa traffic malware, hack hue device ya aapke network ki scanning ka sign ho sakta hai.",
            "UPI_QR": "Scammers payment wale QR code bhejte hain aur kehte hain ki inhe scan karne se aapko paise milenge.",
        },
        "suspicious": "{what} {verdict} lagta hai ({conf} confidence), kyunki: {reasons}.",
        "flagged": "{what_obl} ko {verdict} paaya gaya ({conf} confidence), kyunki: {reasons}.",
        "no_signals": "model ko iska poora pattern unusual laga",
    },
}

# Reviewed translations of advisory_playbook.REMEDIATION, step for step.
REMEDIATION_I18N = {
    "hi": {
        "URL": [
            "इस लिंक को न खोलें, न आगे भेजें, और उस पर कोई जानकारी न डालें।",
            "अगर आपने वहाँ पासवर्ड, OTP या कार्ड नंबर डाल दिया है, तो आधिकारिक ऐप से पासवर्ड बदलें और अपने कार्ड पर लिखे नंबर से बैंक को कॉल करें।",
            "लिंक की शिकायत cybercrime.gov.in पर करें; अगर पैसे गए हैं, तो तुरंत 1930 पर कॉल करें।",
        ],
        "SMS": [
            "इस संदेश के लिंक पर क्लिक न करें, उसमें दिए नंबर पर कॉल न करें और जवाब न दें।",
            "OTP, UPI PIN, CVV या आधार/PAN की जानकारी कभी न दें - बैंक और सरकारी दफ़्तर SMS पर ये कभी नहीं माँगते।",
            "भेजने वाले की शिकायत संचार साथी (चक्षु) पर sancharsaathi.gov.in पर करें; अगर पैसे गए हैं, तो 1930 पर कॉल करें।",
        ],
        "UPI_QR": [
            "पैसे पाने के लिए कभी भी QR स्कैन करने या UPI PIN डालने की ज़रूरत नहीं होती। QR स्कैन करने से हमेशा आपके खाते से पैसे जाते हैं।",
            "इस QR को स्कैन न करें और भुगतान न करें। अगर कोई इसके लिए दबाव डाल रहा है, तो यह धोखाधड़ी है।",
            "अगर पैसे कट गए हैं, तो तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर शिकायत करें; अपने बैंक को भी बताएँ।",
        ],
        "NETWORK_FLOW": [
            "जाँच होने तक इस डिवाइस को Wi-Fi/ईथरनेट से हटा दें।",
            "उस डिवाइस पर पूरा मैलवेयर स्कैन चलाएँ और किसी दूसरे, साफ़ डिवाइस से उसके अकाउंट के पासवर्ड बदलें।",
            "राउटर एडमिन और Wi-Fi पासवर्ड बदलें, अनजान पोर्ट फ़ॉरवर्ड/UPnP बंद करें; गंभीर घटना की रिपोर्ट incident@cert-in.org.in पर करें।",
        ],
        "suspicious": "अगर पक्का न हो, तो संस्था के आधिकारिक ऐप या वेबसाइट से जाँच करें, जिसे आप ख़ुद खोलें - इस संदेश या लिंक से नहीं।",
    },
    "hinglish": {
        "URL": [
            "Is link ko na kholein, na forward karein, aur us par koi details na daalein.",
            "Agar aapne wahan password, OTP ya card number daal diya hai, toh official app se password badlein aur apne card par likhe number se bank ko call karein.",
            "Link ki shikayat cybercrime.gov.in par karein; agar paise gaye hain, toh turant 1930 par call karein.",
        ],
        "SMS": [
            "Is message ke link par click na karein, usmein diye number par call na karein aur reply na karein.",
            "OTP, UPI PIN, CVV ya Aadhaar/PAN details kabhi share na karein - bank aur sarkari daftar SMS par yeh kabhi nahi maangte.",
            "Sender ki shikayat Sanchar Saathi (Chakshu) par sancharsaathi.gov.in par karein; agar paise gaye hain, toh 1930 par call karein.",
        ],
        "UPI_QR": [
            "Paise paane ke liye kabhi bhi QR scan karne ya UPI PIN daalne ki zarurat nahi hoti. QR scan karne se hamesha aapke account se paise jaate hain.",
            "Is QR ko scan na karein aur payment na karein. Agar koi iske liye dabaav daal raha hai, toh yeh scam hai.",
            "Agar paise kat gaye hain, toh turant 1930 par call karein aur cybercrime.gov.in par shikayat karein; apne bank ko bhi batayein.",
        ],
        "NETWORK_FLOW": [
            "Jab tak check na ho, is device ko Wi-Fi/Ethernet se disconnect kar dein.",
            "Us device par poora malware scan chalayein aur kisi doosre, saaf device se uske account passwords badlein.",
            "Router admin aur Wi-Fi password badlein, anjaan port forwards/UPnP band karein; serious incident ki report incident@cert-in.org.in par karein.",
        ],
        "suspicious": "Agar pakka na ho, toh sanstha ke official app ya website se check karein jo aap khud kholein - is message ya link se nahi.",
    },
}

CAVEATS = {
    "hi": {
        "SUSPICIOUS": "ShieldEdge को इसके बारे में पक्का यक़ीन नहीं है। सावधानी रखें और कोई कदम उठाने से पहले आधिकारिक माध्यम से जाँच करें।",
        "GENERAL": "ShieldEdge एक सलाह देने वाला टूल है और हो सकता है कि हर ख़तरा न पकड़ पाए।",
    },
    "hinglish": {
        "SUSPICIOUS": "ShieldEdge ko iske baare mein pakka yakeen nahi hai. Saavdhaan rahein aur koi kadam uthane se pehle official channel se check karein.",
        "GENERAL": "ShieldEdge ek salaah dene wala tool hai aur ho sakta hai ki har khatra na pakad paaye.",
    },
}

HEADINGS = {
    "en": ("EXPLANATION", "WHAT TO DO", "Note"),
    "hi": ("व्याख्या", "क्या करें", "नोट"),
    "hinglish": ("Kyun flag hua", "Kya karein", "Note"),
}


def check_lang(lang: str) -> str:
    if lang not in LANGS:
        raise ValueError(f"unsupported language '{lang}', choose one of {', '.join(LANGS)}")
    return lang


def translate_signal(signal: str, lang: str) -> str:
    """Translate one detector signal; unknown signals are returned unchanged (English)."""
    if lang == "en":
        return signal
    col = 1 if lang == "hi" else 2
    for row in _COMPILED:
        m = row[0].fullmatch(signal)
        if m:
            text = row[col]
            for i, g in enumerate(m.groups(), 1):
                text = text.replace("{%d}" % i, g)
            return text
    return signal


def template_explanation(evidence: dict, lang: str) -> str:
    t = TEMPLATE[lang]
    verdict = evidence.get("verdict", "SUSPICIOUS")
    itype = evidence.get("input_type")
    itype = itype if itype in t["what"] else "URL"
    signals = evidence.get("signals", [])[:4]
    reasons = "; ".join(translate_signal(s, lang).rstrip(".") for s in signals) if signals else t["no_signals"]
    pattern = t["suspicious"] if verdict == "SUSPICIOUS" else t["flagged"]
    first = pattern.format(what=t["what"][itype], what_obl=t["what_obl"][itype], verdict=VERDICT_WORDS[lang].get(verdict, verdict),
                           conf=f"{float(evidence.get('confidence', 0.0)):.0%}", reasons=reasons)
    return f"{first} {t['why'][itype]}"


APP_STEP_I18N = {
    "hi": "इसे इंस्टॉल न करें। अगर कर लिया है: मोबाइल डेटा और Wi-Fi बंद करें, सेटिंग्स > ऐप्स से ऐप हटाएँ, फिर अपने कार्ड पर लिखे नंबर से बैंक को और 1930 पर कॉल करें।",
    "hinglish": "Ise install na karein. Agar kar liya hai: mobile data aur Wi-Fi band karein, Settings > Apps se app hata dein, phir card par likhe number se bank ko aur 1930 par call karein.",
}


def remediation_steps(input_type: str, verdict: str, lang: str, signals=()) -> list:
    table = REMEDIATION_I18N[lang]
    steps = list(table.get(input_type, table["URL"]))
    if verdict == "SUSPICIOUS":
        steps.insert(0, table["suspicious"])
    if needs_app_step(signals):
        steps.insert(0, APP_STEP_I18N[lang])
    return steps


def caveat(verdict: str, lang: str) -> str:
    return CAVEATS[lang]["SUSPICIOUS" if verdict == "SUSPICIOUS" else "GENERAL"]


def format_advisory(explanation: str, steps: list, note: str = "", lang: str = "en") -> str:
    h_expl, h_do, h_note = HEADINGS[lang]
    body = "\n".join(f"{i}. {s}" for i, s in enumerate(steps, 1))
    text = f"[{h_expl}]\n{explanation}\n\n[{h_do}]\n{body}"
    if note:
        text += f"\n\n{h_note}: {note}"
    return text


# Every translated playbook must have exactly the steps of the English one.
assert all(len(REMEDIATION_I18N[l][k]) == len(REMEDIATION[k]) for l in REMEDIATION_I18N for k in REMEDIATION)
