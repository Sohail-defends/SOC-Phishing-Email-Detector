# SOC Phishing Email Detector

Version 1.0 | Python | SOC | Blue Team | Cybersecurity

A hands-on phishing email detection project built while learning SOC operations and defensive cybersecurity.

# Why I Built This

While preparing for a SOC Analyst role, I realized that reading about phishing indicators and actually investigating suspicious emails are two different things.

I wanted to build something practical where I could paste an email, examine its indicators, adjust detection rules, and understand why a message should or should not be flagged.

That's how this project started.

This is not an AI detection model or a commercial security product. It's a rule-based phishing detector that reflects my current understanding of email security and SOC investigation workflows.

I used AI as a coding co-pilot to speed up the Python/Tkinter implementation, which allowed me to spend more time working on the detection logic, designing rules, and testing different email scenarios.

# What Does It Actually Do?

The tool analyzes email information and looks for suspicious patterns that may indicate phishing.

Rather than relying on a single indicator, it combines multiple signals to produce a contextual risk assessment.

# 1. Contextual Correlation

One of the main ideas behind this project is that suspicious words alone do not make an email malicious.

For example, legitimate HR or IT emails may contain words such as "urgent", "verify", or "action required".

The detector considers sender reputation alongside email content:

- Trusted sender + urgent language = Reduced risk score.
- Unknown or suspicious sender + urgent language = Higher risk score.

The goal is to reduce unnecessary alerts and avoid treating every suspicious keyword as a confirmed phishing attempt.

# 2. Typosquatting Detection

Attackers sometimes register domains that look almost identical to legitimate websites.

For example:

- "paypal.com"
- "paypa1.com"

The detector uses fuzzy matching and number-swap normalization to identify look-alike domains.

# 3. Subdomain Analysis

A suspicious domain can hide behind a misleading subdomain.

For example:

"paypa1-security.example.com"

The detector analyzes the registered domain level to help identify misleading domain structures.

# 4. SPF / DKIM / DMARC Heuristics

The tool includes simulated authentication assessments when original email authentication headers are unavailable.

These assessments use domain-related heuristics.

Important: These are not actual SPF, DKIM, or DMARC authentication checks. They do not perform cryptographic verification or validate DNS authentication records.

# 5. URL Extraction and Investigation

- Extracts URLs from email content.
- Does not automatically open extracted URLs.
- Provides options to investigate URLs through VirusTotal and URLScan.io.
- External verification requires a separate user action.

Submitting a URL to an external service may share that URL with the third-party provider.

# 6. Custom Detection Rules

The tool includes separate rule management for:

- Phishing keywords
- Safe indicators
- Suspicious domains

These rules can be updated as new phishing patterns are identified.

# 7. Scan History

The application stores the last 50 scans locally in JSON format.

This makes it possible to revisit previous analyses without entering the same email information again.

# 8. Analyst-Friendly Interface

The application includes:

- Dark-themed graphical interface.
- Scrollable analysis results.
- Category-wise result breakdowns.
- Bubble-style inputs.
- Separate rule management.
- Scan history.

# How to Use

Option 1: Windows Application (No Python Required)

1. Download "PhishingDetector.exe" or the Windows ZIP package.
2. Extract the ZIP file if necessary.
3. Run "PhishingDetector.exe".
4. Enter the sender email address, subject, and email body.
5. Click INITIATE SCAN.
6. Review the risk assessment and detection indicators.
7. Use Manage Rules to update detection rules.
8. Use History to revisit previous scans.

On the first run, the application automatically creates:

- "detection_rules.json" — Stores custom detection rules.
- "scan_history.json" — Stores the last 50 scan records.

These files are stored locally alongside the application. Keep them if you want to preserve your custom rules and scan history.

 # Windows SmartScreen Notice

This is an unsigned educational application. Windows may display an "Unknown Publisher" or "Windows protected your PC" warning.

This warning can appear because the executable is not digitally signed. It does not prove that the application is safe.

Only run it if you have obtained it from a trusted source and are comfortable with its contents. You can also review the Python source code before running the application.

Option 2: Run Using Python

Clone or download this repository.

Run:

python "Phishing Email detector.py"

The application uses Python and its GUI-related libraries. Check the source code for any required dependencies before running it.

# Technologies Used

- Python
- Tkinter
- JSON
- Regular Expressions
- Fuzzy String Matching
- PyInstaller (Windows executable packaging)

# 📂 Repository Contents

File| Purpose
"Phishing Email detector.py"| Main Python source code
"Detection rules json"| Detection rules configuration
"PhishingDetector.exe"| Windows executable
"Phishing detector v1.0 windows zip.zip"| Windows application package
"LICENSE"| Project license
"README.md"| Project documentation

# ⚠️ Honest Limitations

I want to be clear about what this tool can and cannot do.

- It is not a replacement for enterprise email security solutions such as Proofpoint or Mimecast.
- SPF/DKIM/DMARC assessments are heuristic simulations when authentication headers are unavailable.
- It does not perform actual cryptographic email authentication.
- Detection accuracy depends heavily on the quality of the rules maintained by the user.
- Rule-based detection can produce false positives and false negatives.
- A legitimate-looking email is not automatically safe, and a suspicious indicator does not automatically prove an attack.
- External URL reputation checks depend on third-party services.

The results should always be reviewed before making security decisions.

# 🔐 Important Security Notes

- Do not use real passwords or sensitive personal information when testing.
- Test with sample emails or authorized security-testing data.
- Avoid opening suspicious URLs directly.
- Review external URL submissions before sending them to third-party services.
- Keep your scan history and custom rules protected if they contain sensitive information.

# 🧠 What I Learned From Building This

This project helped me understand that phishing detection is not simply about searching for suspicious words.

An analyst needs to consider context, sender reputation, domain structure, URL indicators, and the possibility of false positives.

Building this detector also made me think more carefully about why a detection rule triggers and what additional evidence might be needed before reaching a conclusion.

Sometimes the most useful learning experience is when a tool misses something obvious and you have to investigate why.

I'm still improving my understanding of detection engineering, and this project is part of that learning process.

# 🤝 Feedback and Contributions

I'm continuously learning and improving this project.

If you find a bug, have an idea for a better detection rule, or discover an email sample that bypasses the current logic, feedback is welcome.

Suggestions and constructive criticism are appreciated.

# 📜 Educational Disclaimer

This project is developed for educational purposes and authorized defensive cybersecurity analysis.

It is not intended to replace professional email security products or qualified SOC investigation procedures.

Detection results may contain false positives or false negatives and should be independently reviewed before taking action.

---

Engineered by Sohail Khan

Cybersecurity | SOC Analyst | Blue Team

Built as a practical learning project, one detection rule at a time.


# Screenshots
![Phishing Detector Screenshot 1](Screenshot%20(1921)%20-%20Copy.png)

![Phishing Detector Screenshot 2](Screenshot%20(191).png)

![Phishing Detector Screenshot 3](Screenshot%20(192).png)

![Phishing Detector Screenshot 4](Screenshot%20(193).png)
