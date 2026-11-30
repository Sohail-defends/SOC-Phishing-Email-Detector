import tkinter as tk
from tkinter import ttk, messagebox
import re
import json
import os
import difflib
import ctypes
import webbrowser
import urllib.parse
from datetime import datetime

# --- Fix for Blurry Graphics on High DPI Screens ---
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except:
    pass

# --- Configuration & Storage ---
RULES_FILE = "detection_rules.json"
HISTORY_FILE = "scan_history.json"

FAMOUS_DOMAINS = [
    "google.com", "gmail.com", "microsoft.com", "outlook.com", "office.com",
    "amazon.com", "apple.com", "icloud.com", "paypal.com", "netflix.com",
    "facebook.com", "instagram.com", "linkedin.com", "twitter.com", "x.com",
    "dropbox.com", "adobe.com", "zoom.us", "slack.com", "github.com"
]

class RuleManager:
    def __init__(self):
        self.rules = {
            "phishing_keywords": ["urgent", "verify", "password", "expired", "suspended", "action required", "winner", "click here", "login", "banking", "invoice", "payment failed", "mfa", "2fa", "security alert"],
            "safe_keywords": ["unsubscribe", "newsletter", "official support", "account summary", "receipt", "confirmation", "privacy policy"],
            "suspicious_domains": ["tempmail.com", "10minutemail.com", "xyz.ru", "abc.cn", "bit.ly", "tinyurl.com"],
            "trusted_domains": ["youtube.com", "google.com", "microsoft.com", "amazon.com", "apple.com"]
        }
        self.load_rules()

    def load_rules(self):
        if os.path.exists(RULES_FILE):
            with open(RULES_FILE, 'r') as f:
                self.rules = json.load(f)

    def save_rules(self):
        with open(RULES_FILE, 'w') as f:
            json.dump(self.rules, f, indent=4)

    def add_keywords_bulk(self, text, category):
        items = [item.strip().lower() for item in re.split(r'[,\n]', text) if item.strip()]
        added_count = 0
        for item in items:
            if item not in [k.lower() for k in self.rules[category]]:
                self.rules[category].append(item)
                added_count += 1
        if added_count > 0:
            self.save_rules()
        return added_count

    def get_rules(self):
        return self.rules

class ScanHistory:
    def __init__(self):
        self.history = []
        self.load_history()

    def load_history(self):
        if os.path.exists(HISTORY_FILE):
            try:
                with open(HISTORY_FILE, 'r') as f:
                    self.history = json.load(f)
            except:
                self.history = []

    def save_scan(self, scan_data):
        self.history.insert(0, scan_data)
        if len(self.history) > 50:
            self.history = self.history[:50]
        with open(HISTORY_FILE, 'w') as f:
            json.dump(self.history, f, indent=4)

    def get_history(self):
        return self.history

class PhishingDetectorPro:
    def __init__(self, root):
        self.root = root
        self.root.title("Phishing Email Detector | SOC Analyst Pro")
        self.root.geometry("1100x800")
        self.root.configure(bg="#0f0f0f")
        
        self.font_title = ("Segoe UI", 18, "bold")
        self.font_label = ("Segoe UI", 11)
        self.font_input = ("Consolas", 10)
        self.font_result = ("Consolas", 10)
        self.font_footer = ("Segoe UI", 8)

        self.rule_manager = RuleManager()
        self.scan_history = ScanHistory()
        self.setup_ui()

    def setup_ui(self):
        # Header
        header = tk.Frame(self.root, bg="#1a1a1a", height=70)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        
        tk.Label(header, text="🛡️ Phishing Email Detector", font=self.font_title, fg="#00ffcc", bg="#1a1a1a").pack(side=tk.LEFT, padx=25, pady=15)
        
        btn_frame = tk.Frame(header, bg="#1a1a1a")
        btn_frame.pack(side=tk.RIGHT, padx=25)
        
        history_btn = tk.Button(btn_frame, text="📜 History", command=self.show_history, 
                                bg="#333333", fg="white", font=("Segoe UI", 10, "bold"), relief=tk.FLAT, cursor="hand2")
        history_btn.pack(side=tk.LEFT, padx=5)
        history_btn.bind("<Enter>", lambda e: history_btn.config(bg="#444444"))
        history_btn.bind("<Leave>", lambda e: history_btn.config(bg="#333333"))
        
        rule_btn = tk.Button(btn_frame, text="⚙️ Manage Rules", command=self.open_rule_manager, 
                             bg="#333333", fg="white", font=("Segoe UI", 10, "bold"), relief=tk.FLAT, cursor="hand2")
        rule_btn.pack(side=tk.LEFT, padx=5)
        rule_btn.bind("<Enter>", lambda e: rule_btn.config(bg="#444444"))
        rule_btn.bind("<Leave>", lambda e: rule_btn.config(bg="#333333"))

        # Main Container
        main_container = tk.Frame(self.root, bg="#0f0f0f")
        main_container.pack(fill=tk.BOTH, expand=True, padx=30, pady=20)

        # Left Panel: Input
        left_panel = tk.Frame(main_container, bg="#1a1a1a", width=450)
        left_panel.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 15))
        left_panel.pack_propagate(False)
        
        tk.Label(left_panel, text="EMAIL INPUT", font=("Segoe UI", 12, "bold"), fg="#aaaaaa", bg="#1a1a1a").pack(anchor=tk.W, padx=20, pady=20)
        
        self.create_bubble_input(left_panel, "Sender Email Address", "sender")
        self.create_bubble_input(left_panel, "Subject Line", "subject")
        
        tk.Label(left_panel, text="Email Body Content", fg="#aaaaaa", bg="#1a1a1a", font=self.font_label).pack(anchor=tk.W, padx=20, pady=(15,5))
        self.body_text = tk.Text(left_panel, height=10, bg="#252525", fg="#ffffff", insertbackground="#00ffcc", font=self.font_input, relief=tk.FLAT, bd=0, highlightthickness=1, highlightbackground="#444444")
        self.body_text.pack(fill=tk.X, padx=20, pady=5)

        tk.Label(left_panel, text="Raw Headers (Optional - For SPF/DKIM Check)", fg="#666666", bg="#1a1a1a", font=("Segoe UI", 9)).pack(anchor=tk.W, padx=20, pady=(15,5))
        self.headers_text = tk.Text(left_panel, height=4, bg="#1e1e1e", fg="#888888", font=("Consolas", 8), relief=tk.FLAT, bd=0, highlightthickness=1, highlightbackground="#333333")
        self.headers_text.pack(fill=tk.X, padx=20, pady=5)
        tk.Label(left_panel, text="*Paste full headers if available for auth verification", fg="#555555", bg="#1a1a1a", font=("Segoe UI", 8)).pack(anchor=tk.W, padx=20)

        scan_btn = tk.Button(left_panel, text="🚀 INITIATE SCAN", command=self.perform_scan, 
                             bg="#00ffcc", fg="#0f0f0f", font=("Segoe UI", 12, "bold"), relief=tk.FLAT, cursor="hand2", height=2)
        scan_btn.pack(fill=tk.X, padx=20, pady=20)
        scan_btn.bind("<Enter>", lambda e: scan_btn.config(bg="#00dbb3"))
        scan_btn.bind("<Leave>", lambda e: scan_btn.config(bg="#00ffcc"))

        # Right Panel: SCROLLABLE AREA
        right_panel_outer = tk.Frame(main_container, bg="#1a1a1a")
        right_panel_outer.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.canvas = tk.Canvas(right_panel_outer, bg="#1a1a1a", highlightthickness=0)
        scrollbar = ttk.Scrollbar(right_panel_outer, orient="vertical", command=self.canvas.yview)
        self.scrollable_frame = tk.Frame(self.canvas, bg="#1a1a1a")

        self.scrollable_frame.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.create_window((0, 0), window=self.scrollable_frame, anchor="nw")
        self.canvas.configure(yscrollcommand=scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)

        # Results Area
        tk.Label(self.scrollable_frame, text="ANALYSIS REPORT", font=("Segoe UI", 12, "bold"), fg="#aaaaaa", bg="#1a1a1a").pack(anchor=tk.W, padx=20, pady=20)
        self.result_box = tk.Text(self.scrollable_frame, bg="#000000", fg="#00ffcc", font=self.font_result, relief=tk.FLAT, bd=0, highlightthickness=1, highlightbackground="#333333", state=tk.DISABLED, wrap=tk.WORD, height=18)
        self.result_box.pack(fill=tk.BOTH, expand=True, padx=20, pady=5)

        # Link Sandbox Section
        link_frame = tk.Frame(self.scrollable_frame, bg="#1a1a1a")
        link_frame.pack(fill=tk.X, padx=20, pady=10)
        tk.Label(link_frame, text="EXTRACTED LINKS (Read-Only Analysis)", font=("Segoe UI", 10, "bold"), fg="#ffbb33", bg="#1a1a1a").pack(anchor=tk.W)
        
        self.links_container = tk.Frame(link_frame, bg="#1a1a1a")
        self.links_container.pack(fill=tk.X, pady=5)

        btn_frame_links = tk.Frame(link_frame, bg="#1a1a1a")
        btn_frame_links.pack(fill=tk.X, pady=5)
        tk.Button(btn_frame_links, text="🌐 VirusTotal", command=lambda: self.verify_link("virustotal"), bg="#333333", fg="white", font=("Segoe UI", 9), relief=tk.FLAT).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame_links, text="🔍 URLScan.io", command=lambda: self.verify_link("urlscan"), bg="#333333", fg="white", font=("Segoe UI", 9), relief=tk.FLAT).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame_links, text="🕵️ Manual Search", command=lambda: self.verify_link("manual"), bg="#333333", fg="white", font=("Segoe UI", 9), relief=tk.FLAT).pack(side=tk.LEFT, padx=5)

        tk.Label(self.scrollable_frame, text="ANALYST NOTES", font=("Segoe UI", 12, "bold"), fg="#aaaaaa", bg="#1a1a1a").pack(anchor=tk.W, padx=20, pady=(20,5))
        self.notes_text = tk.Text(self.scrollable_frame, height=5, bg="#252525", fg="white", insertbackground="white", font=self.font_input, relief=tk.FLAT, bd=0, highlightthickness=1, highlightbackground="#444444")
        self.notes_text.pack(fill=tk.BOTH, padx=20, pady=5)

        footer_frame = tk.Frame(self.scrollable_frame, bg="#1a1a1a", height=40)
        footer_frame.pack(fill=tk.X, pady=(20, 10))
        tk.Label(footer_frame, text="Engineered by SK", font=self.font_footer, fg="#444444", bg="#1a1a1a").pack(pady=5)

    def _on_mousewheel(self, event):
        self.canvas.yview_scroll(int(-1*(event.delta/120)), "units")

    def create_bubble_input(self, parent, placeholder, attr_name):
        frame = tk.Frame(parent, bg="#1a1a1a")
        frame.pack(fill=tk.X, padx=20, pady=10)
        tk.Label(frame, text=placeholder, fg="#888888", bg="#1a1a1a", font=self.font_label).pack(anchor=tk.W)
        entry = tk.Entry(frame, bg="#252525", fg="white", insertbackground="#00ffcc", font=self.font_input, relief=tk.FLAT, bd=0, highlightthickness=2, highlightbackground="#333333", highlightcolor="#00ffcc")
        entry.pack(fill=tk.X, pady=(5,0), ipady=8, ipadx=10)
        setattr(self, f"{attr_name}_entry", entry)

    def show_history(self):
        hist_window = tk.Toplevel(self.root)
        hist_window.title("Scan History")
        hist_window.geometry("700x500")
        hist_window.configure(bg="#1a1a1a")

        tk.Label(hist_window, text="Previous Scans (Last 50)", font=("Segoe UI", 12, "bold"), fg="white", bg="#1a1a1a").pack(pady=15)

        listbox = tk.Listbox(hist_window, bg="#252525", fg="white", font=self.font_input, selectbackground="#00ffcc", selectforeground="#0f0f0f")
        listbox.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)

        history = self.scan_history.get_history()
        for i, scan in enumerate(history):
            display = f"[{scan['timestamp']}] {scan['verdict']} | {scan['sender']} | Score: {scan['score']}"
            listbox.insert(tk.END, display)

        def load_selected():
            selection = listbox.curselection()
            if selection:
                idx = selection[0]
                scan = history[idx]
                self.sender_entry.delete(0, tk.END)
                self.sender_entry.insert(0, scan['sender'])
                self.subject_entry.delete(0, tk.END)
                self.subject_entry.insert(0, scan['subject'])
                self.body_text.delete("1.0", tk.END)
                self.body_text.insert("1.0", scan['body'])
                self.update_report(scan['verdict'], scan['color'], scan['findings'], scan['recommendations'], scan['categories'])
                hist_window.destroy()

        tk.Button(hist_window, text="Load Selected Scan", command=load_selected, bg="#00ffcc", fg="#0f0f0f", font=("Segoe UI", 10, "bold")).pack(pady=10)

    def open_rule_manager(self):
        rule_window = tk.Toplevel(self.root)
        rule_window.title("Detection Rules Manager")
        rule_window.geometry("600x600")
        rule_window.configure(bg="#1a1a1a")

        cat_frame = tk.Frame(rule_window, bg="#1a1a1a")
        cat_frame.pack(fill=tk.X, padx=20, pady=10)
        current_cat = ["phishing_keywords"]

        def switch_category(cat):
            current_cat[0] = cat
            label_text.config(text=f"Add to {cat.replace('_', ' ').title()} (Comma separated)")

        tk.Button(cat_frame, text="🚨 Phishing", command=lambda: switch_category("phishing_keywords"), bg="#ff4444", fg="white", font=("Segoe UI", 9), relief=tk.FLAT).pack(side=tk.LEFT, padx=5)
        tk.Button(cat_frame, text="✅ Safe", command=lambda: switch_category("safe_keywords"), bg="#00ffcc", fg="#0f0f0f", font=("Segoe UI", 9), relief=tk.FLAT).pack(side=tk.LEFT, padx=5)
        tk.Button(cat_frame, text="🔗 Suspicious Domains", command=lambda: switch_category("suspicious_domains"), bg="#ffbb33", fg="#0f0f0f", font=("Segoe UI", 9), relief=tk.FLAT).pack(side=tk.LEFT, padx=5)

        label_text = tk.Label(rule_window, text="Add to Phishing Keywords (Comma separated)", fg="white", bg="#1a1a1a", font=self.font_label)
        label_text.pack(pady=10)
        
        new_rule_entry = tk.Text(rule_window, bg="#252525", fg="white", font=self.font_input, height=5)
        new_rule_entry.pack(padx=20, fill=tk.X, ipady=5)

        def add_rule():
            text = new_rule_entry.get("1.0", tk.END)
            if text.strip():
                count = self.rule_manager.add_keywords_bulk(text, current_cat[0])
                if count > 0:
                    messagebox.showinfo("Success", f"{count} rules added!", parent=rule_window)
                    new_rule_entry.delete("1.0", tk.END)
                else:
                    messagebox.showwarning("Duplicate", "Rules already exist.", parent=rule_window)
        
        tk.Button(rule_window, text="Add Bulk Rules", command=add_rule, bg="#00ffcc", fg="#0f0f0f", font=("Segoe UI", 10, "bold")).pack(pady=15)

    def extract_links(self, text):
        return re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', text)

    def check_typosquatting(self, sender_email):
        """Advanced typosquatting detection with number-swap and subdomain handling"""
        if "@" not in sender_email:
            return False, "Invalid Email Format"
        
        full_domain = sender_email.split('@')[1].lower()
        parts = full_domain.split('.')
        registered_domain = '.'.join(parts[-2:]) if len(parts) >= 2 else full_domain
        
        # Check registered domain against famous brands (Lowered cutoff to 0.75)
        best_match = difflib.get_close_matches(registered_domain, FAMOUS_DOMAINS, n=1, cutoff=0.75)
        
        if best_match:
            matched_domain = best_match[0]
            if registered_domain != matched_domain:
                return True, f"Typosquatting Alert: '{registered_domain}' mimics '{matched_domain}' (Similarity: 75%)"
        
        # Check for number-letter swaps (e.g., paypa1 -> paypal)
        swap_map = {'0':'o','1':'l','3':'e','4':'a','5':'s','8':'b'}
        normalized = re.sub(r'[0-9]', lambda m: swap_map.get(m.group(), m.group()), registered_domain)
        
        if normalized != registered_domain:
            norm_match = difflib.get_close_matches(normalized, FAMOUS_DOMAINS, n=1, cutoff=0.85)
            if norm_match and normalized != norm_match[0]:
                return True, f"Number-Letter Swap Detected: '{registered_domain}' → '{normalized}' mimics '{norm_match[0]}'"
        
        return False, "Clean Domain"

    def analyze_link_domain(self, link):
        """Extracts registered domain from any URL including subdomains"""
        try:
            parsed = urllib.parse.urlparse(link)
            hostname = parsed.netloc.lower()
            if ':' in hostname:
                hostname = hostname.split(':')[0]
            
            parts = hostname.split('.')
            registered_domain = '.'.join(parts[-2:]) if len(parts) >= 2 else hostname
            
            return {
                'full_hostname': hostname,
                'registered_domain': registered_domain,
                'is_http': not link.startswith('https://'),
                'has_subdomain': len(parts) > 2
            }
        except:
            return None

    def simulate_auth_check(self, sender_email, raw_headers):
        auth_status = {"spf": "Unknown", "dkim": "Unknown", "dmarc": "Unknown"}
        notes = []
        
        if "@" not in sender_email:
            return auth_status, ["Invalid sender format"]

        domain = sender_email.split('@')[1].lower()
        
        if raw_headers and len(raw_headers) > 20:
            headers_lower = raw_headers.lower()
            if "spf=pass" in headers_lower: auth_status["spf"] = "Pass"
            elif "spf=fail" in headers_lower or "spf=softfail" in headers_lower: auth_status["spf"] = "Fail"
            
            if "dkim=pass" in headers_lower: auth_status["dkim"] = "Pass"
            elif "dkim=fail" in headers_lower: auth_status["dkim"] = "Fail"
            
            if "dmarc=pass" in headers_lower: auth_status["dmarc"] = "Pass"
            elif "dmarc=fail" in headers_lower: auth_status["dmarc"] = "Fail"
            
            notes.append("Authentication verified from raw headers")
        else:
            if domain in ["gmail.com", "yahoo.com", "outlook.com", "hotmail.com"]:
                auth_status["spf"] = "Likely Pass"
                auth_status["dkim"] = "Likely Pass"
                auth_status["dmarc"] = "Likely Pass"
                notes.append("Headers missing. Major provider detected - assuming standard auth.")
            elif any(td in domain for td in ["google.com", "microsoft.com", "amazon.com", "apple.com"]):
                auth_status["spf"] = "Likely Pass"
                auth_status["dkim"] = "Likely Pass" 
                auth_status["dmarc"] = "Strict"
                notes.append("Headers missing. Trusted enterprise domain - high probability of valid auth.")
            else:
                auth_status["spf"] = "Unverified"
                auth_status["dkim"] = "Unverified"
                auth_status["dmarc"] = "Unverified"
                notes.append("⚠️ HEADERS MISSING: Cannot verify SPF/DKIM. Treat with caution.")
                
        return auth_status, notes

    def verify_link(self, service):
        try:
            links = []
            for widget in self.links_container.winfo_children():
                if isinstance(widget, tk.Frame):
                    for child in widget.winfo_children():
                        if isinstance(child, tk.Label) and child.cget("text").startswith("http"):
                            links.append(child.cget("text"))
            if not links:
                messagebox.showwarning("No Links", "No links found to verify.")
                return
            target_link = links[0]
            if service == "virustotal": url = f"https://www.virustotal.com/gui/search/{target_link}"
            elif service == "urlscan": url = f"https://urlscan.io/search/#{target_link}"
            else: url = f"https://www.google.com/search?q={target_link}"
            webbrowser.open(url)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def copy_to_clipboard(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        messagebox.showinfo("Copied", "Link copied to clipboard!")

    def perform_scan(self):
        sender = self.sender_entry.get().strip()
        subject = self.subject_entry.get().strip()
        body = self.body_text.get("1.0", tk.END).strip()
        raw_headers = self.headers_text.get("1.0", tk.END).strip()
        
        rules = self.rule_manager.get_rules()
        risk_score = 0
        trust_score = 0
        findings = []
        recommendations = []
        categories = {"Sender": [], "Content": [], "Links": [], "Authentication": []}

        if not sender and not subject and not body:
            self.update_report("⚠️ INSUFFICIENT DATA", "#ffbb33", ["Provide Sender, Subject, or Body."], [], {})
            return

        # 1. Authentication Check
        auth_status, auth_notes = self.simulate_auth_check(sender, raw_headers)
        categories["Authentication"] = [f"SPF: {auth_status['spf']}", f"DKIM: {auth_status['dkim']}", f"DMARC: {auth_status['dmarc']}"]
        categories["Authentication"].extend(auth_notes)
        
        if auth_status['spf'] == 'Fail' or auth_status['dkim'] == 'Fail':
            risk_score += 40
            recommendations.append("Auth failure detected. High confidence of spoofing.")

        # 2. Sender Analysis
        sender_domain = ""
        if sender and "@" in sender:
            sender_domain = sender.split('@')[1].lower()
            if any(td in sender_domain for td in rules['trusted_domains']):
                trust_score += 30
                categories["Sender"].append("Trusted Domain")
                
            is_typo, typo_msg = self.check_typosquatting(sender)
            if is_typo:
                risk_score += 50
                categories["Sender"].append(f"CRITICAL: {typo_msg}")
                recommendations.append("Verify sender via out-of-band channel.")
            
            if any(sd in sender_domain for sd in rules['suspicious_domains']):
                risk_score += 40
                categories["Sender"].append("Known Malicious Domain")
                recommendations.append("Block domain immediately.")
        else:
            categories["Sender"].append("Missing/Invalid Sender")

        # 3. Content Analysis with CORRELATED weighting
        if subject or body:
            combined_text = (subject + " " + body).lower()
            
            found_safe = [w for w in rules['safe_keywords'] if w in combined_text]
            if found_safe:
                trust_score += len(found_safe) * 10
                categories["Content"].append(f"Safe Indicators: {', '.join(found_safe)}")

            found_phish = [w for w in rules['phishing_keywords'] if w in combined_text]
            if found_phish:
                multiplier = 0.3 if trust_score >= 20 else 1.0
                added_risk = int(len(found_phish) * 5 * multiplier)
                risk_score += added_risk
                
                if multiplier < 1.0:
                    categories["Content"].append(f"Suspicious Keywords (REDUCED WEIGHT due to trusted sender): {', '.join(found_phish)}")
                    recommendations.append("Keywords detected but sender is trusted. Likely legitimate alert.")
                else:
                    categories["Content"].append(f"Suspicious Keywords (FULL WEIGHT - untrusted sender): {', '.join(found_phish)}")
                    recommendations.append("Analyze context carefully. Untrusted sender + urgent language = high risk.")
        else:
            categories["Content"].append("No content provided for analysis")

        # 4. Link Analysis (Read-Only + Subdomain Check)
        links = self.extract_links(body)
        for widget in self.links_container.winfo_children():
            widget.destroy()

        if links:
            for link in links:
                lf = tk.Frame(self.links_container, bg="#1a1a1a")
                lf.pack(fill=tk.X, pady=2)
                tk.Label(lf, text=link, fg="white", bg="#252525", font=self.font_input, anchor=tk.W, padx=5).pack(side=tk.LEFT, fill=tk.X, expand=True)
                tk.Button(lf, text="Copy", command=lambda l=link: self.copy_to_clipboard(l), bg="#444444", fg="white", font=("Segoe UI", 8), relief=tk.FLAT).pack(side=tk.RIGHT, padx=5)

                link_info = self.analyze_link_domain(link)
                if link_info:
                    if any(pat in link_info['registered_domain'] for pat in rules['suspicious_domains']):
                        risk_score += 15
                        categories["Links"].append(f"Malicious Domain: {link_info['registered_domain']}")
                        recommendations.append("Do NOT click. Verify externally.")
                    
                    if link_info['is_http']:
                        risk_score += 10
                        categories["Links"].append(f"Insecure HTTP Link: {link[:50]}...")
                        recommendations.append("Legitimate services use HTTPS. HTTP is a strong phishing indicator.")
                    
                    if link_info['has_subdomain']:
                        sub_check, sub_msg = self.check_typosquatting(f"user@{link_info['full_hostname']}")
                        if sub_check:
                            risk_score += 20
                            categories["Links"].append(f"Subdomain Typosquatting: {sub_msg}")
                            recommendations.append("Attackers use subdomains to mimic legitimate brands.")
                else:
                    categories["Links"].append(f"Unparseable Link: {link[:40]}...")
        else:
            tk.Label(self.links_container, text="No links detected.", fg="#666666", bg="#1a1a1a").pack(anchor=tk.W)

        # Final Verdict
        net_score = max(0, risk_score - (trust_score * 0.5))
        if net_score > 40:
            verdict, color = "🚨 HIGH PROBABILITY PHISHING", "#ff4444"
            recommendations.append("Isolate & reset credentials if clicked.")
        elif net_score > 15:
            verdict, color = "⚠️ SUSPICIOUS - VERIFY CONTEXT", "#ffbb33"
            recommendations.append("Cross-check with sender.")
        else:
            verdict, color = "✅ LIKELY LEGITIMATE", "#00ffcc"
            recommendations.append("Standard monitoring.")

        scan_record = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "sender": sender, "subject": subject, "body": body[:100] + "...",
            "verdict": verdict, "color": color, "score": net_score,
            "findings": findings, "recommendations": recommendations, "categories": categories
        }
        self.scan_history.save_scan(scan_record)
        self.update_report(verdict, color, findings, recommendations, categories)

    def update_report(self, verdict, color, findings, recommendations, categories):
        report = f"VERDICT: {verdict}\n\n--- AUTHENTICATION STATUS ---\n"
        for line in categories.get("Authentication", ["Not Checked"]):
            report += f"  • {line}\n"
            
        report += "\n--- CATEGORY ANALYSIS ---\n"
        for cat, indicators in categories.items():
            if cat == "Authentication": continue
            report += f"\n[{cat}]\n"
            if indicators:
                for ind in indicators: report += f"  • {ind}\n"
            else:
                report += f"  • No specific indicators\n"
        
        report += f"\n--- RECOMMENDED ACTIONS ---\n"
        for r in recommendations: report += f"➤ {r}\n"

        self.result_box.config(state=tk.NORMAL)
        self.result_box.delete("1.0", tk.END)
        self.result_box.insert(tk.END, report)
        self.result_box.config(state=tk.DISABLED)
        self.result_box.config(fg=color)

if __name__ == "__main__":
    root = tk.Tk()
    app = PhishingDetectorPro(root)
    root.mainloop()
