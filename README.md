#  Phishing Email Detector (SOC Project)

I built this tool while preparing for my SOC analyst role to better understand how phishing detection actually works in practice. Instead of just reading about indicators, I wanted something hands-on where I could test emails, tweak rules, and see how correlation logic reduces false positives.

It’s not a commercial product or an AI model — it’s a rule-based detector that reflects my current understanding of email security workflows. I used AI as a co-pilot to speed up the Python/Tkinter implementation so I could spend more time designing the actual detection engine and testing it against different email scenarios and sample messages.

## What It Actually Does

-   **Contextual Correlation:** Doesn’t just flag "urgent" keywords blindly. Weighs sender reputation against content to avoid crying wolf on legitimate HR/IT emails.
-   **Typosquatting Detection:** Uses fuzzy matching + number-swap normalization to catch look-alike domains like `paypa1.com` vs `paypal.com`.
-   **Subdomain Analysis:** Detects attacks hidden in subdomains (e.g., `paypa1-security.example.com`) by analyzing the registered domain level.
-   **SPF/DKIM Heuristics:** Uses domain reputation heuristics to produce simulated SPF/DKIM/DMARC assessments when raw authentication headers are unavailable. These assessments are not actual authentication verification.
-   **Persistent Scan History:** Saves last 50 scans locally so I can revisit previous analyses without re-entering data.
-   **Dual Rule Management:** Separate bulk inputs for phishing keywords, safe indicators, and suspicious domains. Lets me adapt quickly as new trends emerge.
-   **Read-Only URL Analysis:** The tool does not automatically access extracted URLs. External verification through VirusTotal or URLScan.io requires a separate user action and may involve sending the URL to a third-party service.
-   **Analyst-Friendly UI:** Dark theme, scrollable results, category-wise breakdowns, and bubble-style inputs designed for long analysis sessions.

## Quick Start

```bash
python "Phishing Emails Detector.py"
```

No external dependencies required beyond standard Python libraries. Rules and history are stored locally in JSON files (automatically created on first run).

## ⚠️ Honest Limitations

-   This is **not** a replacement for enterprise tools like Proofpoint or Mimecast.
-   SPF/DKIM checks are heuristic simulations when headers are missing — not cryptographic verification.
-   Detection accuracy depends entirely on the quality of rules you maintain. Garbage in, garbage out.
-   Built for learning and personal use. Always verify critical alerts through proper SOC channels.

## Why I Built This

Reading about phishing indicators felt abstract until I had to decide: *Should this email be flagged?* Building this forced me to think like an analyst — balancing false positives vs. false negatives, understanding why context matters, and realizing that no single indicator tells the whole story.

If you’re also preparing for SOC roles and want to move beyond theory, I’d encourage you to build something similar. The real learning happens when your tool misses something obvious and you have to figure out why.

## Contributing

Feel free to fork, suggest better detection logic, or share phishing samples that broke my rules. I’m still learning and genuinely welcome feedback that helps improve the engine.

## Educational Disclaimer

This project is developed for educational and authorized security analysis purposes. It is not a replacement for professional email security solutions. Detection results may contain false positives or false negatives and should be independently reviewed before taking action.
