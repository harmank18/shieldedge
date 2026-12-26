# Likely jury questions, with short answers

Say what was measured, where, and what is not proven yet. Numbers are from [results/benchmarks.md](../results/benchmarks.md) and [technical_report.md](technical_report.md) unless another file is named.

## The idea
**Why not just use Truecaller, or the spam filter in Google Messages?**
Use them too. ShieldEdge adds three things: it explains *why* in Hindi, Hinglish or English and what to do next; it protects every device at home, including a TV that cannot run an app; and no message leaves the house. We have not compared our accuracy with theirs.

**Who is it for?**
Families where one person is comfortable with technology and the others are not. That person sets it up once (about 30 minutes, [HOME_SETUP.md](HOME_SETUP.md)); the others only see a warning.

**Won't people ignore the warnings?**
They would if it cried wolf, so we work hardest on false alarms: when only the model is unsure, the warning is yellow, never red, and genuine bank alerts, OTPs and official links stay quiet. We have not yet tested this with real families.

## Accuracy
**How good is it?**
On unseen data: links F1 0.944 (4.0% false alarms), real 2022–25 scam SMS F1 0.960 (1.3%), network traffic F1 0.980 (2.5%).

**And on Indian messages?**
F1 0.913 with 9.9% false alarms, on AI-generated Indian messages from the same source as part of our training data, so real results may be worse. That is why we are collecting real SMS with consent ([data/collection](../data/collection/README.md)). This is our biggest open question.

**How do you know you are not testing on training data?**
We found and removed that ourselves. Websites are split so no site is in both training and test; with a random split, 52% of test links shared a site with training. Repeated SMS are removed before splitting. Network tests use a different day.

**What does it miss?**
Scams on trusted platforms such as Google Forms, new domains that look ordinary, and scams made only by voice call. On its own, away from home, the phone caught 75 of 80 test scams. In Tamil, Bengali, Urdu and six more scripts it checks only links, numbers and organisation names, and the family page says "ShieldEdge cannot read this language yet" instead of giving an all-clear.

## Llama and Arm
**What does Llama do?**
It explains a warning in simple English. It never decides one: small detectors do that in milliseconds. So a trick inside a message cannot talk Llama into calling it safe.

**Why not let Llama decide, or write Hindi?**
We tested Hindi on Llama 3.2 1B: it gave empty text and twice reversed the safety advice. Hindi and Hinglish use text we wrote and checked.

**What if Llama makes something up?**
A checker rejects any link, number or "this is safe" that is not in the evidence, and a ready-made explanation is shown. On the Pi, 17 of 19 passed; the other two were replaced.

**How does it run on Arm?**
ExecuTorch with XNNPACK and KleidiAI on the Raspberry Pi 5's Cortex-A76 cores, INT4 weights: 765 MB instead of 2.4 GB, 14.5 tokens per second, 1.08 GB of memory, a full explanation in 7.8 seconds, no GPU.

**Why two threads and not four?**
We measured it. Writing each word is limited by memory speed, not computing power: 14.5 tokens per second with two threads, 11.9 with four.

## Privacy and security
**How do you prove nothing leaves the house?**
With the network off, a packet capture recorded 0 packets during a full analysis. With the scam shield on, normal website lookups still go to the same resolver as before; messages never do.

**What do you store?**
A fingerprint (hash) of flagged messages, not the text, plus a list of what was stopped: the type, the time, the device and, for links, the website name. An anonymised copy is saved only if someone ticks the box.

**The app can read all my messages. Why should I trust it?**
It reads notifications only from SMS and chat apps, checks them on the phone, and can send them only to a home-network address, after that device has proved it is yours. It has no account and no cloud. The code is open.

**What if the scammer is on the phone, asking for the OTP?**
Callers asking for the code is a common way to steal money, so the app watches for it: if a code arrives during a call, it shows "do not tell this code to the caller". It needs no extra permission and does not know who is calling. Tried on an emulator with a simulated call.

**Can families install it easily?**
Not yet from a download: Google's protections in India may refuse browser-installed apps that read notifications, which is good for families. For the pilot we install it by cable. A public version would go through the Play Store's review.

**Could a scammer get a family member to switch it off?**
They can try. Unblocking a site takes two taps, with a warning in between that says anyone asking for this is a scammer.

**What can the Pi not see?**
Encrypted DNS (Android "Private DNS") goes around the scam shield, and the Pi sees other devices' internet traffic only if it is the home's Wi-Fi access point.

## Honest status
**What has not been tested yet?**
A real phone with the real WhatsApp and SMS apps (the app was tested on an Android 15 emulator with simulated notifications); the Phase 2 features on the Raspberry Pi; a real home network; and real families. Update this list as January's work is done.

**Can I try it now?**
Yes, without any hardware: `./scripts/live.sh` opens ShieldEdge Live, a virtual home where you send the family a scam. The real SMS detector runs in your own browser, so you can switch off the internet and write your own scam. The Wi-Fi scenes are replays and are labelled so.
`./scripts/demo_phase2.sh` runs the family page, home alerts and scam shield on any Linux laptop, with throwaway data.
