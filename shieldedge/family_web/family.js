"use strict";
const $ = (id) => document.getElementById(id);
const T = {
  en: { title: "Check a message",
        big_text: "Larger text", app_title: "ShieldEdge", tab_home: "Home", tab_check: "Check a message",
        week_title: "This week ShieldEdge", n_blocked: "scam websites blocked", n_warned: "scam messages caught", n_home: "Wi-Fi problems found",
        sos_btn: "I clicked a link / I paid money", sos_sub: "Tap here: what to do in the first 10 minutes",
        stopped_title: "What ShieldEdge stopped", stopped_none: "Nothing yet. ShieldEdge is watching quietly.",
        unblock: "This is a genuine website: stop blocking it", unblock_ask: "Allow this only if you know the website yourself. If someone on the phone or in a message told you to open it, it is a scam. Tap again to allow it.", unblocked: "Allowed. It can take a minute to open.",
        app_get: "Get instant warnings on this phone (Android)", app_why: "The ShieldEdge app warns you the moment a scam SMS or WhatsApp message arrives, before you open it.", app_download: "Download the app", app_allow: "Open the downloaded file. If the phone asks, allow your browser to install apps, and switch that off again afterwards.", app_blocked: "If the phone refuses to install it, leave its protection on. The person who set up ShieldEdge can install the app with a cable.", app_open: "Connect the app to this home", app_pin: "In the app, enter the household PIN, press Save, then allow it to see new messages.", app_only: "Install it only from this page at home. Never install an app from a link or file in a message: that is a scam.", app_other: "For another phone in the house, scan this with its camera:",
        name_title: "Name this phone", name_help: "So the list says \"Papa's phone\" instead of a number.", save: "Save", back: "← Back", name_saved: "Saved",
        sos_title: "Don't panic. Do these now, in this order:",
        sos_1930: "Call 1930 (cyber fraud helpline) right now",
        sos_1930_why: "The sooner you call, the better the chance the bank can freeze the money. Tell them the time, amount and UPI ID or account it went to.",
        sos_block: "Block your card and UPI", sos_block_how: "Open your bank app and block the card / turn off UPI, or call the number on the back of your card. Do not use any number from the scam message.",
        sos_apps: "Remove any app they told you to install", sos_apps_how: "AnyDesk, TeamViewer, QuickSupport or an .apk file: uninstall it. If you shared your screen, switch the phone to flight mode first.",
        sos_pw: "Change passwords and PINs", sos_pw_how: "Change your UPI PIN, net-banking password and email password from a different, safe phone if you can.",
        sos_report: "File a complaint at cybercrime.gov.in", sos_report_how: "Keep screenshots of the message, the payment and the caller's number. They are needed for the complaint.",
        sos_tell: "Tell the family", sos_tell_how: "Scammers often call back pretending to be police or the bank \"to help recover the money\". That is a second scam. Real police never ask for money.",
        st_ok: "Your home is protected", st_alert: "Problem found on the home Wi-Fi", st_alert_sub: "See below for what to do.",
        st_off: "Home protection is off", st_off_sub: "Message checks work, but the Wi-Fi watch and scam shield are not running.",
        on_shield: "Scam shield on", on_watch: "Wi-Fi watch on",
        ev_blocked: "Blocked a scam website: {d}", ev_checked_scam: "Caught a scam ({d})", ev_app_warning: "Warned about a scam message on the phone",
        ev_home: "A device on the Wi-Fi acted like it was hacked", ev_dns: "A device tried to open a scam website", ev_beacon: "A device kept contacting a suspicious server", device: "Device {ip}", this_phone: "This phone",
        sender_label: "Who sent it? (optional: the name or number at the top of the SMS, e.g. VM-SBIINB or +91 98…)",
        unknown: "A number or UPI ID alone cannot be judged",
        unread: "ShieldEdge cannot read this language yet", unread_note: "It checked only the links, numbers and organisation names, and found nothing wrong with them. Do not act on it if it asks for money, an OTP or a PIN. Ask someone you trust to read it with you.",
        unknown_note: "ShieldEdge has no report of it in this house. It is a scam if it asks for an OTP, UPI PIN, card details, money to 'receive' money, or a screen-sharing app such as AnyDesk. Paste the whole message for a proper check.",
        trust: "In this house ShieldEdge was right {r} of {n} times you told it.",
        fb_q: "Was this answer right?", fb_yes: "Yes, right", fb_no: "No, wrong",
        fb_save: "Also save an anonymised copy on this home device to help improve ShieldEdge (names, numbers and private link parts are removed; nothing leaves the house).",
        fb_thanks: "Thank you!", fb_saved: "Thank you! An anonymised copy was saved on this device.",
        fb_notsaved: "Thank you! The copy was not saved because it still looked personal.",
        report_title: "Report it", report_help: "Copy these details into a complaint at cybercrime.gov.in, Sanchar Saathi (Chakshu), or read them out when you call 1930.", copy: "Copy report details", copied: "Copied",
        speak: "Read it aloud", stop: "Stop reading",
        qr: "Check a QR code (photo or screenshot)", no_qr: "No QR code found in that picture. Try a closer, sharper photo.",
        qr_pay_note: "Only scan it if YOU want to pay them. You never need to scan a QR code to receive money.",
        home_title: "Home Wi-Fi", home_watching: "ShieldEdge is watching your home Wi-Fi. No problems found.",
        home_off: "The home Wi-Fi watch is not running on the ShieldEdge device.", home_alert: "Problem on your home Wi-Fi",
        home_alerts: "ShieldEdge found something on your home Wi-Fi:", prompt: "Paste the SMS, WhatsApp message or link you are unsure about:",
        check: "Check it", checking: "Checking…", private: "Checked on this home device. Nothing is sent to the internet.",
        what_to_do: "What to do", call: "Lost money? Call 1930 now", pin_help: "Enter the household PIN shown on the ShieldEdge device.",
        pin_go: "Continue", wrong_pin: "Wrong PIN. Try again.", too_many: "Too many tries. Wait a minute.",
        bad: "Danger: this looks like a scam", warn: "Be careful: this looks suspicious", safe: "No warning signs found",
        safe_note: "Still: never share an OTP, UPI PIN or password with anyone, even if they say they are from your bank.",
        empty: "Paste a message first.", error: "Could not check right now. Is the ShieldEdge device on?" },
  hi: { title: "संदेश जाँचें",
        big_text: "बड़े अक्षर", app_title: "ShieldEdge", tab_home: "घर", tab_check: "संदेश जाँचें",
        week_title: "इस हफ़्ते ShieldEdge ने", n_blocked: "धोखाधड़ी वाली वेबसाइटें रोकीं", n_warned: "धोखाधड़ी वाले संदेश पकड़े", n_home: "Wi-Fi पर समस्याएँ पकड़ीं",
        sos_btn: "मैंने लिंक खोला / पैसे भेज दिए", sos_sub: "यहाँ दबाएँ: पहले 10 मिनट में क्या करें",
        stopped_title: "ShieldEdge ने क्या रोका", stopped_none: "अभी तक कुछ नहीं। ShieldEdge चुपचाप नज़र रख रहा है।",
        unblock: "यह असली वेबसाइट है: इसे न रोकें", unblock_ask: "तभी अनुमति दें जब आप इस वेबसाइट को खुद जानते हों। अगर किसी ने फ़ोन या संदेश में इसे खोलने को कहा है, तो यह धोखाधड़ी है। अनुमति देने के लिए फिर से दबाएँ।", unblocked: "अनुमति दे दी गई। खुलने में एक मिनट लग सकता है।",
        app_get: "इस फ़ोन पर तुरंत चेतावनी पाएँ (Android)", app_why: "धोखाधड़ी वाला SMS या WhatsApp संदेश आते ही ShieldEdge ऐप आपको बता देता है, उसे खोलने से पहले।", app_download: "ऐप डाउनलोड करें", app_allow: "डाउनलोड हुई फ़ाइल खोलें। फ़ोन पूछे तो ब्राउज़र को ऐप इंस्टॉल करने की अनुमति दें, और बाद में उसे फिर बंद कर दें।", app_blocked: "अगर फ़ोन इंस्टॉल न करने दे, तो उसकी सुरक्षा बंद न करें। जिसने ShieldEdge लगाया है, उनसे केबल से ऐप इंस्टॉल करवाएँ।", app_open: "ऐप को इस घर से जोड़ें", app_pin: "ऐप में घर का PIN डालें, सेव दबाएँ, फिर संदेश देखने की अनुमति दें।", app_only: "इसे सिर्फ़ घर पर इसी पेज से इंस्टॉल करें। किसी संदेश के लिंक या फ़ाइल से कभी ऐप इंस्टॉल न करें: वह धोखाधड़ी है।", app_other: "घर के दूसरे फ़ोन के लिए, उसके कैमरे से इसे स्कैन करें:",
        name_title: "इस फ़ोन का नाम रखें", name_help: "ताकि सूची में नंबर की जगह \"पापा का फ़ोन\" लिखा आए।", save: "सहेजें", back: "← वापस", name_saved: "सहेज लिया",
        sos_title: "घबराएँ नहीं। अभी ये काम इसी क्रम में करें:",
        sos_1930: "अभी 1930 (साइबर धोखाधड़ी हेल्पलाइन) पर कॉल करें",
        sos_1930_why: "जितनी जल्दी कॉल करेंगे, बैंक के पैसे रोक पाने की संभावना उतनी ज़्यादा है। समय, रकम और जिस UPI ID या खाते में पैसे गए, वह बताएँ।",
        sos_block: "अपना कार्ड और UPI बंद करें", sos_block_how: "बैंक ऐप खोलकर कार्ड ब्लॉक करें / UPI बंद करें, या कार्ड के पीछे लिखे नंबर पर कॉल करें। धोखाधड़ी वाले संदेश का कोई नंबर इस्तेमाल न करें।",
        sos_apps: "उनके कहने पर डाला गया ऐप हटाएँ", sos_apps_how: "AnyDesk, TeamViewer, QuickSupport या कोई .apk फ़ाइल: उसे अनइंस्टॉल करें। अगर स्क्रीन शेयर की थी, तो पहले फ़ोन को फ़्लाइट मोड में डालें।",
        sos_pw: "पासवर्ड और PIN बदलें", sos_pw_how: "UPI PIN, नेट-बैंकिंग पासवर्ड और ईमेल पासवर्ड बदलें, हो सके तो किसी दूसरे सुरक्षित फ़ोन से।",
        sos_report: "cybercrime.gov.in पर शिकायत दर्ज करें", sos_report_how: "संदेश, भुगतान और कॉल करने वाले के नंबर के स्क्रीनशॉट रखें। शिकायत में इनकी ज़रूरत पड़ती है।",
        sos_tell: "परिवार को बताएँ", sos_tell_how: "धोखेबाज़ अक्सर दोबारा पुलिस या बैंक बनकर \"पैसे वापस दिलाने\" के लिए कॉल करते हैं। वह दूसरी धोखाधड़ी है। असली पुलिस कभी पैसे नहीं माँगती।",
        st_ok: "आपका घर सुरक्षित है", st_alert: "घर के Wi-Fi पर समस्या मिली", st_alert_sub: "नीचे देखें क्या करना है।",
        st_off: "घर की सुरक्षा बंद है", st_off_sub: "संदेश जाँच काम करती है, पर Wi-Fi निगरानी और स्कैम शील्ड चालू नहीं हैं।",
        on_shield: "स्कैम शील्ड चालू", on_watch: "Wi-Fi निगरानी चालू",
        ev_blocked: "धोखाधड़ी वाली वेबसाइट रोकी: {d}", ev_checked_scam: "धोखाधड़ी पकड़ी ({d})", ev_app_warning: "फ़ोन पर धोखाधड़ी वाले संदेश की चेतावनी दी",
        ev_home: "Wi-Fi पर एक डिवाइस हैक हुए जैसा बर्ताव कर रहा था", ev_dns: "एक डिवाइस ने धोखाधड़ी वाली वेबसाइट खोलने की कोशिश की", ev_beacon: "एक डिवाइस बार-बार किसी संदिग्ध सर्वर से जुड़ रहा था", device: "डिवाइस {ip}", this_phone: "यह फ़ोन",
        sender_label: "किसने भेजा? (वैकल्पिक: SMS के ऊपर लिखा नाम या नंबर, जैसे VM-SBIINB या +91 98…)",
        unknown: "सिर्फ़ नंबर या UPI ID से फ़ैसला नहीं हो सकता",
        unread: "ShieldEdge अभी यह भाषा नहीं पढ़ सकता", unread_note: "इसने सिर्फ़ लिंक, नंबर और संस्थाओं के नाम जाँचे, और उनमें कोई गड़बड़ी नहीं मिली। अगर इसमें पैसे, OTP या PIN माँगा गया है, तो कुछ न करें। किसी भरोसेमंद व्यक्ति के साथ इसे पढ़ें।",
        unknown_note: "इस घर में इसकी कोई शिकायत दर्ज नहीं है। अगर यह OTP, UPI PIN, कार्ड की जानकारी, पैसे पाने के लिए पैसे, या AnyDesk जैसा स्क्रीन-शेयरिंग ऐप माँगे, तो यह धोखाधड़ी है। सही जाँच के लिए पूरा संदेश चिपकाएँ।",
        trust: "इस घर में आपके बताए {n} में से {r} बार ShieldEdge सही था।",
        fb_q: "क्या यह जवाब सही था?", fb_yes: "हाँ, सही", fb_no: "नहीं, गलत",
        fb_save: "ShieldEdge को बेहतर बनाने के लिए इसकी गुमनाम कॉपी इसी घर के डिवाइस पर सहेजें (नाम, नंबर और लिंक के निजी हिस्से हटा दिए जाते हैं; कुछ भी घर से बाहर नहीं जाता)।",
        fb_thanks: "धन्यवाद!", fb_saved: "धन्यवाद! गुमनाम कॉपी इस डिवाइस पर सहेज ली गई।",
        fb_notsaved: "धन्यवाद! कॉपी सहेजी नहीं गई क्योंकि उसमें अब भी निजी जानकारी लग रही थी।",
        report_title: "शिकायत करें", report_help: "ये जानकारी cybercrime.gov.in या संचार साथी (चक्षु) की शिकायत में चिपकाएँ, या 1930 पर कॉल करते समय पढ़कर बताएँ।", copy: "शिकायत की जानकारी कॉपी करें", copied: "कॉपी हो गया",
        speak: "सुनें", stop: "रोकें",
        qr: "QR कोड जाँचें (फ़ोटो या स्क्रीनशॉट)", no_qr: "इस तस्वीर में कोई QR कोड नहीं मिला। पास से साफ़ फ़ोटो लें।",
        qr_pay_note: "इसे तभी स्कैन करें जब आप ख़ुद उन्हें पैसे देना चाहते हों। पैसे पाने के लिए कभी QR स्कैन नहीं करना पड़ता।",
        home_title: "घर का Wi-Fi", home_watching: "ShieldEdge आपके घर के Wi-Fi पर नज़र रख रहा है। कोई समस्या नहीं मिली।",
        home_off: "ShieldEdge डिवाइस पर घर के Wi-Fi की निगरानी चालू नहीं है।", home_alert: "घर के Wi-Fi पर समस्या",
        home_alerts: "ShieldEdge को आपके घर के Wi-Fi पर कुछ मिला है:", prompt: "जिस SMS, व्हाट्सऐप संदेश या लिंक पर शक है, उसे यहाँ चिपकाएँ:",
        check: "जाँचें", checking: "जाँच हो रही है…", private: "जाँच इसी घर के डिवाइस पर होती है। कुछ भी इंटरनेट पर नहीं भेजा जाता।",
        what_to_do: "क्या करें", call: "पैसे गए? अभी 1930 पर कॉल करें", pin_help: "ShieldEdge डिवाइस पर दिखाया गया घर का PIN डालें।",
        pin_go: "आगे बढ़ें", wrong_pin: "गलत PIN। फिर से कोशिश करें।", too_many: "बहुत ज़्यादा कोशिशें। एक मिनट रुकें।",
        bad: "ख़तरा: यह धोखाधड़ी लगती है", warn: "सावधान: यह संदिग्ध लगता है", safe: "कोई ख़तरे का संकेत नहीं मिला",
        safe_note: "फिर भी: OTP, UPI PIN या पासवर्ड किसी को न बताएँ, चाहे वह ख़ुद को बैंक से बताए।",
        empty: "पहले कोई संदेश चिपकाएँ।", error: "अभी जाँच नहीं हो पाई। क्या ShieldEdge डिवाइस चालू है?" },
  hinglish: { title: "Message check karein",
        big_text: "Bade akshar", app_title: "ShieldEdge", tab_home: "Ghar", tab_check: "Message check",
        week_title: "Is hafte ShieldEdge ne", n_blocked: "scam websites rokin", n_warned: "scam messages pakde", n_home: "Wi-Fi problems pakdi",
        sos_btn: "Maine link khola / paise bhej diye", sos_sub: "Yahan dabayein: pehle 10 minute mein kya karein",
        stopped_title: "ShieldEdge ne kya roka", stopped_none: "Abhi tak kuch nahi. ShieldEdge chupchaap nazar rakh raha hai.",
        unblock: "Yeh asli website hai: ise na rokein", unblock_ask: "Tabhi allow karein jab aap is website ko khud jaante hon. Agar kisi ne phone ya message mein ise kholne ko kaha hai, to yeh scam hai. Allow karne ke liye phir se dabayein.", unblocked: "Allow kar diya. Khulne mein ek minute lag sakta hai.",
        app_get: "Is phone par turant warning paayein (Android)", app_why: "Scam SMS ya WhatsApp message aate hi ShieldEdge app aapko bata deta hai, use kholne se pehle.", app_download: "App download karein", app_allow: "Download hui file kholein. Phone pooche to browser ko app install karne ki permission dein, aur baad mein use phir band kar dein.", app_blocked: "Agar phone install na karne de, to uski suraksha band na karein. Jisne ShieldEdge lagaya hai, unse cable se app install karwayein.", app_open: "App ko is ghar se jodein", app_pin: "App mein ghar ka PIN daalein, Save dabayein, phir messages dekhne ki permission dein.", app_only: "Ise sirf ghar par isi page se install karein. Kisi message ke link ya file se kabhi app install na karein: woh scam hai.", app_other: "Ghar ke doosre phone ke liye, uske camera se ise scan karein:",
        name_title: "Is phone ka naam rakhein", name_help: "Taaki list mein number ki jagah \"Papa ka phone\" likha aaye.", save: "Save", back: "← Wapas", name_saved: "Save ho gaya",
        sos_title: "Ghabrayein nahi. Abhi yeh kaam isi order mein karein:",
        sos_1930: "Abhi 1930 (cyber fraud helpline) par call karein",
        sos_1930_why: "Jitni jaldi call karenge, bank ke paise rok paane ka chance utna zyada. Time, amount aur jis UPI ID ya account mein paise gaye, woh batayein.",
        sos_block: "Apna card aur UPI band karein", sos_block_how: "Bank app kholkar card block karein / UPI band karein, ya card ke peeche likhe number par call karein. Scam message ka koi number use na karein.",
        sos_apps: "Unke kehne par daala gaya app hatayein", sos_apps_how: "AnyDesk, TeamViewer, QuickSupport ya koi .apk file: use uninstall karein. Agar screen share ki thi, toh pehle phone flight mode mein daalein.",
        sos_pw: "Password aur PIN badlein", sos_pw_how: "UPI PIN, net-banking password aur email password badlein, ho sake toh kisi doosre safe phone se.",
        sos_report: "cybercrime.gov.in par complaint karein", sos_report_how: "Message, payment aur call karne wale ke number ke screenshots rakhein. Complaint mein inki zaroorat padti hai.",
        sos_tell: "Family ko batayein", sos_tell_how: "Scammers aksar dobara police ya bank bankar \"paise wapas dilane\" ke liye call karte hain. Woh doosra scam hai. Asli police kabhi paise nahi maangti.",
        st_ok: "Aapka ghar surakshit hai", st_alert: "Ghar ke Wi-Fi par problem mili", st_alert_sub: "Neeche dekhein kya karna hai.",
        st_off: "Ghar ki suraksha band hai", st_off_sub: "Message check kaam karta hai, par Wi-Fi nigrani aur scam shield chalu nahi hain.",
        on_shield: "Scam shield chalu", on_watch: "Wi-Fi nigrani chalu",
        ev_blocked: "Scam website block ki: {d}", ev_checked_scam: "Scam pakda ({d})", ev_app_warning: "Phone par scam message ki warning di",
        ev_home: "Wi-Fi par ek device hack hue jaisa behave kar raha tha", ev_dns: "Ek device ne scam website kholne ki koshish ki", ev_beacon: "Ek device baar-baar kisi suspicious server se jud raha tha", device: "Device {ip}", this_phone: "Yeh phone",
        sender_label: "Kisne bheja? (optional: SMS ke upar likha naam ya number, jaise VM-SBIINB ya +91 98…)",
        unknown: "Sirf number ya UPI ID se faisla nahi ho sakta",
        unread: "ShieldEdge abhi yeh bhasha nahi padh sakta", unread_note: "Isne sirf link, number aur sansthaon ke naam jaanche, aur unmein koi gadbadi nahi mili. Agar ismein paise, OTP ya PIN maanga gaya hai, to kuch na karein. Kisi bharosemand vyakti ke saath ise padhein.",
        unknown_note: "Is ghar mein iski koi shikayat darj nahi hai. Agar yeh OTP, UPI PIN, card details, paise paane ke liye paise, ya AnyDesk jaisa screen-sharing app maange, toh yeh scam hai. Sahi check ke liye poora message paste karein.",
        trust: "Is ghar mein aapke bataye {n} mein se {r} baar ShieldEdge sahi tha.",
        fb_q: "Kya yeh jawab sahi tha?", fb_yes: "Haan, sahi", fb_no: "Nahi, galat",
        fb_save: "ShieldEdge ko behtar banane ke liye iski anonymous copy isi ghar ke device par save karein (naam, number aur link ke private hisse hata diye jaate hain; kuch bhi ghar se bahar nahi jaata).",
        fb_thanks: "Dhanyavaad!", fb_saved: "Dhanyavaad! Anonymous copy is device par save ho gayi.",
        fb_notsaved: "Dhanyavaad! Copy save nahi hui kyunki usmein ab bhi private jaankari lag rahi thi.",
        report_title: "Shikayat karein", report_help: "Yeh details cybercrime.gov.in ya Sanchar Saathi (Chakshu) ki shikayat mein paste karein, ya 1930 par call karte waqt padhkar batayein.", copy: "Report details copy karein", copied: "Copy ho gaya",
        speak: "Sunein", stop: "Rokein",
        qr: "QR code check karein (photo ya screenshot)", no_qr: "Is photo mein koi QR code nahi mila. Paas se saaf photo lein.",
        qr_pay_note: "Ise tabhi scan karein jab aap khud unhe paise dena chahte hon. Paise paane ke liye kabhi QR scan nahi karna padta.",
        home_title: "Ghar ka Wi-Fi", home_watching: "ShieldEdge aapke ghar ke Wi-Fi par nazar rakh raha hai. Koi problem nahi mili.",
        home_off: "ShieldEdge device par ghar ke Wi-Fi ki nigrani chalu nahi hai.", home_alert: "Ghar ke Wi-Fi par problem",
        home_alerts: "ShieldEdge ko aapke ghar ke Wi-Fi par kuch mila hai:", prompt: "Jis SMS, WhatsApp message ya link par shak hai, use yahan paste karein:",
        check: "Check karein", checking: "Check ho raha hai…", private: "Check isi ghar ke device par hota hai. Kuch bhi internet par nahi jaata.",
        what_to_do: "Kya karein", call: "Paise gaye? Abhi 1930 par call karein", pin_help: "ShieldEdge device par dikhaya gaya ghar ka PIN daalein.",
        pin_go: "Aage badhein", wrong_pin: "Galat PIN. Phir try karein.", too_many: "Bahut zyada try. Ek minute rukein.",
        bad: "Khatra: yeh scam lagta hai", warn: "Saavdhaan: yeh suspicious lagta hai", safe: "Koi khatre ka sign nahi mila",
        safe_note: "Phir bhi: OTP, UPI PIN ya password kisi ko na batayein, chahe woh khud ko bank se bataye.",
        empty: "Pehle koi message paste karein.", error: "Abhi check nahi ho paaya. Kya ShieldEdge device on hai?" },
};
let lang = localStorage.getItem("se-lang");
if (!T[lang]) lang = "hi";  // most family members read Hindi; one tap switches
const t = (k) => T[lang][k];

const mark = (button, on) => { button.classList.toggle("on", on); button.setAttribute("aria-pressed", String(on)); };
function applyLang() {
  document.documentElement.lang = lang === "hinglish" ? "en" : lang;
  document.querySelectorAll("[data-t]").forEach((n) => { n.textContent = t(n.dataset.t); });
  document.querySelectorAll("[data-label]").forEach((n) => n.setAttribute("aria-label", t(n.dataset.label)));
  document.querySelectorAll("[data-lang]").forEach((b) => mark(b, b.dataset.lang === lang));
}
document.querySelectorAll("[data-lang]").forEach((b) => b.addEventListener("click", () => {
  lang = b.dataset.lang; localStorage.setItem("se-lang", lang); applyLang(); refresh(); showTrust();
  if (!$("result").hidden && $("msg").value.trim()) check();
}));

function takeShared() {
  const m = location.hash.match(/^#share=(.*)$/);
  if (!m) return "";
  history.replaceState(null, "", "/");  // do not keep the message in the address bar or history
  try { return decodeURIComponent(m[1]); } catch (e) { return ""; }
}

async function check() {
  const text = $("msg").value.trim();
  if (!text) { $("msg").focus(); $("msg").placeholder = t("empty"); return; }
  const btn = $("go");
  btn.disabled = true; btn.textContent = t("checking");
  try {
    const r = await fetch("/api/check", { method: "POST", headers: { "Content-Type": "application/json" },
                                           body: JSON.stringify({ text, lang, sender: $("sender").value.trim() }) });
    if (r.status === 401) { showPin(); return; }
    show(await r.json());
  } catch (e) {
    show({ verdict: "ERROR" });
  } finally {
    btn.disabled = false; btn.textContent = t("check");
  }
}

let lastCheck = null;  // {text, verdict}: what the feedback buttons refer to
async function sendFeedback(right) {
  if (!lastCheck) return;
  $("fbYes").disabled = $("fbNo").disabled = true;
  const save = $("fbSave").checked;
  localStorage.setItem("se-save", save ? "1" : "0");
  try {
    const r = await fetch("/api/feedback", { method: "POST", headers: { "Content-Type": "application/json" },
      // the text goes only to this home device: it keeps hashed scammer contacts, and a copy only if save is ticked
      body: JSON.stringify({ verdict: lastCheck.verdict, right, save, text: lastCheck.text }) });
    const d = await r.json();
    $("fbThanks").textContent = !save ? t("fb_thanks") : d.saved ? t("fb_saved") : t("fb_notsaved");
    if (d.stats) {
      const vals = Object.values(d.stats);
      trustStats = { right: vals.reduce((a, v) => a + v.right, 0), total: vals.reduce((a, v) => a + v.right + v.wrong, 0) };
      showTrust();
    }
  } catch (e) { $("fbThanks").textContent = t("fb_thanks"); }
}
$("more").addEventListener("click", async () => {
  const btn = $("more");
  btn.disabled = true;
  btn.textContent = "Thinking on this device… (about 3-10 s)";
  try {
    const r = await fetch("/api/explain", { method: "POST", headers: { "Content-Type": "application/json" },
                                            body: JSON.stringify({ text: $("msg").value.trim() }) });
    const d = await r.json();
    const out = $("moreText");
    out.hidden = false;
    out.textContent = r.status === 429 ? "Another explanation is running; try again in a few seconds."
      : d.explanation ? `${d.explanation} (${d.llm ? "Llama 3.2 1B, on this device" : "ShieldEdge template"}, ${d.seconds} s)`
      : "Could not explain this one.";
  } catch (e) {
    $("moreText").hidden = false; $("moreText").textContent = "Could not reach the ShieldEdge device.";
  } finally {
    btn.hidden = true;
  }
});
$("fbYes").addEventListener("click", () => sendFeedback(true));
$("fbNo").addEventListener("click", () => sendFeedback(false));
$("fbSave").checked = localStorage.getItem("se-save") === "1";

function show(d) {
  $("result").hidden = false;
  const v = $("verdict");
  const level = d.verdict === "SAFE" ? "safe" : ["SUSPICIOUS", "ERROR", "UNKNOWN"].includes(d.verdict) ? "warn" : "bad";
  v.className = "verdict " + level;
  v.textContent = d.verdict === "ERROR" ? t("error") : d.verdict === "UNKNOWN" ? t(d.kind === "LANGUAGE" ? "unread" : "unknown") : t(level);
  const info = (d.info || []).join(" ");
  $("explain").textContent = d.verdict === "UNKNOWN" ? t(d.kind === "LANGUAGE" ? "unread_note" : "unknown_note") : d.kind === "UPI_QR"
    ? [d.verdict === "SAFE" ? info : (d.explanation || info), t("qr_pay_note")].join(" ")
    : d.verdict === "SAFE" ? t("safe_note") : (d.explanation || "");
  const steps = $("steps");
  steps.replaceChildren();
  (d.steps || []).forEach((s) => { const li = document.createElement("li"); li.textContent = s; steps.append(li); });
  $("stepsTitle").hidden = !(d.steps || []).length;
  $("call1930").hidden = level !== "bad";
  $("caveat").textContent = d.caveat || "";
  const valid = ["SAFE", "SUSPICIOUS", "SCAM", "PHISHING"].includes(d.verdict);
  // Llama 3.2 1B explains in English only (Hindi/Hinglish use vetted text: the 1B model was unsafe there)
  $("more").hidden = !(lang === "en" && valid && d.verdict !== "SAFE" && !d.fromPhoto);
  $("more").disabled = false;
  $("more").textContent = "Explain in more detail (Llama on this device)";
  $("moreText").hidden = true;
  $("fbBox").hidden = !valid;
  $("fbYes").disabled = $("fbNo").disabled = false;
  $("fbThanks").textContent = "";
  lastCheck = valid ? { verdict: d.verdict, text: d.fromPhoto ? "" : $("msg").value.trim() } : null;
  $("reportBox").hidden = !d.report;
  $("reportText").value = d.report || "";
  $("copyReport").textContent = t("copy");
  if ("speechSynthesis" in window) { speechSynthesis.cancel(); $("speak").hidden = false; $("speak").textContent = t("speak"); }
  v.scrollIntoView({ behavior: "smooth", block: "start" });
}

// Two taps, with a warning in between: a scammer on the phone may tell the victim to unblock the site
let asking = "";  // the site whose first tap was made (the list is redrawn every few seconds)
function unblockButton(site) {
  const box = document.createElement("div");
  const note = document.createElement("p"); note.className = "warn-note"; note.setAttribute("role", "status");
  note.textContent = t("unblock_ask"); note.hidden = asking !== site;
  const b = document.createElement("button"); b.className = "tool"; b.textContent = t("unblock");
  b.addEventListener("click", async () => {
    if (asking !== site) { asking = site; note.hidden = false; return; }
    asking = ""; b.disabled = true;
    const r = await fetch("/api/unblock", { method: "POST", headers: { "Content-Type": "application/json" },
                                            body: JSON.stringify({ site }) }).catch(() => null);
    note.textContent = r && r.ok ? t("unblocked") : t("error"); note.hidden = false;
  });
  box.append(note, b);
  return box;
}

let homeSeen = Number(sessionStorage.getItem("se-home-seen") || 0);
let homeState = { enabled: false, watching: false, alerts: 0 };
async function pollHome() {
  if ($("tabs").hidden) return;
  let d;
  try { d = await fetch(`/api/home?lang=${lang}`).then((r) => r.json()); } catch (e) { return; }
  homeState = { enabled: !!d.enabled, watching: !!d.watching, alerts: (d.alerts || []).filter((a) => a.kind !== "blocked").length };  // a blocked site is not a problem at home
  if (!d.enabled) { $("homeBox").hidden = true; return; }
  $("homeBox").hidden = false;
  const list = $("homeAlerts");
  list.replaceChildren();
  (d.alerts || []).slice().reverse().forEach((a) => {
    const card = document.createElement("div");
    card.className = "home-alert";
    const when = document.createElement("div"); when.className = "when"; when.textContent = a.time;
    const h = document.createElement("h3"); h.textContent = a.kind === "blocked" ? t("ev_blocked").replace("{d}", a.site) : t("home_alert");
    const p = document.createElement("p"); p.textContent = a.explanation;
    const ol = document.createElement("ol");
    a.steps.forEach((s) => { const li = document.createElement("li"); li.textContent = s; ol.append(li); });
    card.append(when, h, p, ol);
    if (a.site) card.append(unblockButton(a.site));
    list.append(card);
  });
  const status = $("homeStatus");
  status.className = (d.alerts || []).length ? "hint" : "hint ok-line";
  status.textContent = !d.watching && !(d.alerts || []).length ? t("home_off")
    : (d.alerts || []).length ? t("home_alerts") : t("home_watching");
  const newest = Math.max(0, ...(d.alerts || []).map((a) => a.id));
  if (newest > homeSeen) {
    if (homeSeen && navigator.vibrate) navigator.vibrate([200, 100, 200]);
    homeSeen = newest; sessionStorage.setItem("se-home-seen", String(newest));
  }
}

// ------------------------------------------------------------- read aloud and large text
const VOICE_LANG = { en: "en-IN", hi: "hi-IN", hinglish: "en-IN" };
function speakResult() {
  if (!("speechSynthesis" in window)) return;
  if (speechSynthesis.speaking) { speechSynthesis.cancel(); $("speak").textContent = t("speak"); return; }
  const parts = [$("verdict").textContent, $("explain").textContent];
  const steps = [...$("steps").children].map((li, i) => `${i + 1}. ${li.textContent}`);
  if (steps.length) parts.push(t("what_to_do"), ...steps);
  const u = new SpeechSynthesisUtterance(parts.join(". "));
  u.lang = VOICE_LANG[lang];
  u.rate = 0.9;  // a little slower than default, easier to follow
  const voice = speechSynthesis.getVoices().find((v) => v.lang === u.lang || v.lang.startsWith(u.lang.split("-")[0]));
  if (voice) u.voice = voice;
  u.onend = u.onerror = () => { $("speak").textContent = t("speak"); };
  $("speak").textContent = t("stop");
  speechSynthesis.speak(u);
}
$("speak").addEventListener("click", speakResult);
$("copyReport").addEventListener("click", async () => {
  const box = $("reportText");
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(box.value);
    else { box.select(); document.execCommand("copy"); }  // plain HTTP on the home network
    $("copyReport").textContent = t("copied");
  } catch (e) { box.select(); }
});
function setLarge(on) {
  document.body.classList.toggle("large", on);
  $("bigText").setAttribute("aria-pressed", String(on));
  localStorage.setItem("se-large", on ? "1" : "0");
}
$("bigText").addEventListener("click", () => setLarge(!document.body.classList.contains("large")));
setLarge(localStorage.getItem("se-large") === "1");

let trustStats = null;
function showTrust() {
  const el = $("trust");
  if (!trustStats || trustStats.total < 5) { el.hidden = true; return; }
  el.hidden = false;
  el.textContent = t("trust").replace("{r}", trustStats.right).replace("{n}", trustStats.total);
}

// ------------------------------------------------------------- home safety screen
const EV_ICON = { blocked: "🛡", checked_scam: "✉", app_warning: "📱", dns: "🔗" };
let summary = null;
function fmtTime(ts) {
  return new Date(ts * 1000).toLocaleString(lang === "hi" ? "hi-IN" : "en-IN",
                                            { weekday: "short", hour: "2-digit", minute: "2-digit" });
}
function deviceLabel(dev) {
  if (summary && summary.names[dev]) return summary.names[dev];
  if (summary && dev === summary.you) return t("this_phone");
  return t("device").replace("{ip}", dev);
}
function eventText(e) {
  const key = { blocked: "ev_blocked", checked_scam: "ev_checked_scam", app_warning: "ev_app_warning",
                dns: "ev_dns", beacon: "ev_beacon" }[e.kind] || "ev_home";
  return t(key).replace("{d}", e.detail || "");
}
async function refreshSummary() {
  if ($("tabs").hidden) return;
  try {
    const r = await fetch("/api/summary");
    if (r.status === 401) { showPin(); return; }
    summary = await r.json();
  } catch (e) { return; }
  $("nBlocked").textContent = summary.week.blocked;
  $("nWarned").textContent = summary.week.warned;
  $("nHome").textContent = summary.week.home_alerts;
  const on = [];
  if (summary.protected.shield) on.push(t("on_shield"));
  if (summary.protected.watch || homeState.watching) on.push(t("on_watch"));
  const box = $("status");
  if (homeState.alerts) {
    box.className = "status alert"; $("statusIcon").textContent = "!";
    $("statusTitle").textContent = t("st_alert"); $("statusSub").textContent = t("st_alert_sub");
  } else if (!on.length) {
    box.className = "status off"; $("statusIcon").textContent = "–";
    $("statusTitle").textContent = t("st_off"); $("statusSub").textContent = t("st_off_sub");
  } else {
    box.className = "status ok"; $("statusIcon").textContent = "✓";
    $("statusTitle").textContent = t("st_ok"); $("statusSub").textContent = on.join(" · ");
  }
  const list = $("timeline");
  list.replaceChildren();
  summary.timeline.forEach((e) => {
    const li = document.createElement("li");
    const ic = document.createElement("span"); ic.className = "ic"; ic.textContent = EV_ICON[e.kind] || "⚠";
    const body = document.createElement("div");
    const what = document.createElement("div"); what.textContent = eventText(e);
    const when = document.createElement("div"); when.className = "when";
    when.textContent = `${fmtTime(e.ts)} · ${e.name || deviceLabel(e.device)}`;
    body.append(what, when); li.append(ic, body); list.append(li);
  });
  $("timelineEmpty").hidden = summary.timeline.length > 0;
  if (document.activeElement !== $("deviceName")) $("deviceName").value = summary.names[summary.you] || "";
}
async function refresh() { await pollHome(); await refreshSummary(); }

let tab = "home";
function setTab(name) {
  tab = name;
  $("safeBox").hidden = name !== "home"; $("checkBox").hidden = name !== "check"; $("sosBox").hidden = name !== "sos";
  mark($("tabHome"), name === "home"); mark($("tabCheck"), name === "check");
  if (name === "home") refresh();
  window.scrollTo(0, 0);
}
$("tabHome").addEventListener("click", () => setTab("home"));
$("tabCheck").addEventListener("click", () => setTab("check"));
// The pressed button disappears: move a screen reader to the first line of the steps, and back again
$("sosBtn").addEventListener("click", () => { setTab("sos"); $("sosTitle").focus(); });
$("sosBack").addEventListener("click", () => { setTab("home"); $("sosBtn").focus({ preventScroll: true }); });
$("nameForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  await fetch("/api/devices", { method: "POST", headers: { "Content-Type": "application/json" },
                                body: JSON.stringify({ name: $("deviceName").value.trim() }) }).catch(() => {});
  $("deviceName").blur(); refreshSummary();
});
$("speakHome").addEventListener("click", () => {
  if (!("speechSynthesis" in window)) return;
  if (speechSynthesis.speaking) { speechSynthesis.cancel(); return; }
  const parts = [$("statusTitle").textContent, $("statusSub").textContent, t("week_title"),
                 `${$("nBlocked").textContent} ${t("n_blocked")}`, `${$("nWarned").textContent} ${t("n_warned")}`,
                 `${$("nHome").textContent} ${t("n_home")}`];
  const u = new SpeechSynthesisUtterance(parts.join(". "));
  u.lang = VOICE_LANG[lang]; u.rate = 0.9;
  speechSynthesis.speak(u);
});

function showPin() {
  $("pinBox").hidden = false; ["tabs", "safeBox", "checkBox", "sosBox"].forEach((id) => { $(id).hidden = true; });
  $("pin").focus();
}
function showCheck(startTab) { $("pinBox").hidden = true; $("tabs").hidden = false; setTab(startTab || tab); }
setInterval(refresh, 15000);

$("pinForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
                                        body: JSON.stringify({ pin: $("pin").value.trim() }) });
  if (r.ok) { $("pinErr").textContent = ""; fetch("/api/session").then((q) => q.json()).then((q) => showApp(q.app)).catch(() => {}); const has = !!$("msg").value.trim(); showCheck(has ? "check" : "home"); if (has) check(); return; }
  const d = await r.json().catch(() => ({}));
  $("pinErr").textContent = t(d.error === "too_many" ? "too_many" : "wrong_pin");
});
$("go").addEventListener("click", check);
$("qrIn").addEventListener("change", async () => {
  const file = $("qrIn").files[0];
  if (!file) return;
  const form = new FormData();
  form.append("image", file);
  form.append("lang", lang);
  const label = $("qrBtn");
  label.textContent = t("checking");
  try {
    const r = await fetch("/api/check-qr", { method: "POST", body: form });
    if (r.status === 401) { showPin(); return; }
    const d = await r.json();
    if (d.error === "no_qr") { show({ verdict: "NO_QR", explanation: "", steps: [] });
      $("verdict").className = "verdict warn"; $("verdict").textContent = t("no_qr"); $("explain").textContent = ""; }
    else show(Object.assign(d, { fromPhoto: true }));
  } catch (e) {
    show({ verdict: "ERROR" });
  } finally {
    label.textContent = t("qr"); $("qrIn").value = "";
  }
});

// The Android app, when this device has a copy to offer (see find_apk in family.py)
function showApp(app) {
  $("appBox").hidden = !app;
  if (!app) return;
  $("appQr").src = "/app/qr.png";
  $("appOpen").href = "shieldedge://setup?address=" + encodeURIComponent(app.address);
}

(async function start() {
  applyLang();
  const shared = takeShared();
  if (shared) $("msg").value = shared;
  const s = await fetch("/api/session").then((r) => r.json()).catch(() => ({ authed: false }));
  trustStats = s.feedback || null;
  showTrust();
  showApp(s.app);
  if (s.authed) { showCheck(shared ? "check" : "home"); if (shared) check(); } else { showPin(); }
  if ("serviceWorker" in navigator && window.isSecureContext) navigator.serviceWorker.register("/sw.js").catch(() => {});
})();
