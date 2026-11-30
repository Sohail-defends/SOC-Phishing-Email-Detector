PHISHING EMAIL DETECTOR | SOC LEARNING PROJECT v1.0
 Built by Sohail Khan SOC Analyst 

I built this while studying for my SOC analyst role because 
reading about phishing indicators felt too abstract. I wanted 
to actually see how detection works when you have to decide: 
"Should this email be flagged or not?"

This isn't an AI model or commercial product. It's a rule-
based detector that reflects my current understanding of how 
real analysts think. I used AI to speed up the Python/Tkinter 
coding so I could focus on designing the actual detection logic 
and testing it against different email scenarios myself.


HOW TO USE (NO PYTHON REQUIRED)

1. Double-click "PhishingDetector.exe" to launch.
2. Paste sender email, subject, and body into the fields.
3. Click "INITIATE SCAN" for instant risk assessment.
4. Use "Manage Rules" to add new keywords/domains as threats 
   evolve. Check "History" to revisit previous analyses.

First run automatically creates:
  • detection_rules.json (your custom rules)
  • scan_history.json (last 50 scans)
These files stay in the same folder as the EXE. Do not delete 
them if you want to keep your rules and history.


WHAT MAKES THIS DIFFERENT (CONTEXTUAL CORRELATION)

Most basic tools just flag words like "urgent" or "verify". 
But legitimate IT/HR emails use those exact same words! 

This tool uses contextual correlation — it weighs the SENDER 
reputation against the CONTENT before making a decision:

• Trusted domain + urgent keywords = Reduced risk score 
  (Likely legitimate alert)
• Unknown/suspicious domain + urgent keywords = Full risk 
  score (High probability phishing)
• Number-swap typosquatting (paypa1 → paypal) detected via 
  normalization, not just fuzzy matching
• Subdomain attacks hidden in URLs (e.g., paypa1-security.
  example.com) are analyzed at registered domain level
• HTTP links flagged as strong phishing indicator since 
  legitimate services always use HTTPS
• SPF/DKIM heuristics simulate auth checks when headers are 
  missing, based on domain reputation

It doesn't just detect suspicious words — it understands WHY 
they're suspicious in context.


⚠️ IMPORTANT SECURITY NOTES

WINDOWS SMARTSCREEN WARNING:
This is an unsigned educational tool. Windows may show 
"Windows protected your PC" or "Unknown Publisher". This is 
EXPECTED for community-built security utilities.
→ Click "More info" → "Run anyway"

HONEST LIMITATIONS:
• Not a replacement for enterprise tools (Proofpoint, Mimecast)
• SPF/DKIM checks are heuristic simulations — not crypto 
  verification
• Detection accuracy depends entirely on rule quality you 
  maintain. Garbage in, garbage out.
• Always verify critical alerts through proper SOC channels


WHY I BUILT THIS

Reading about phishing indicators felt abstract until I had to 
decide: Should this email be flagged? Building this forced me 
to think like an analyst — balancing false positives vs. false 
negatives, understanding why context matters, and realizing no 
single indicator tells the whole story.
The real learning happens when your 
tool misses something obvious and you have to figure out why.


FEEDBACK WELCOME

Found a bug? Have a better detection rule? Share a phishing 
sample that broke my logic? I'm still learning and genuinely 
welcome feedback that helps improve the engine.

Built with ❤️ for the SOC community | Educational Use Only