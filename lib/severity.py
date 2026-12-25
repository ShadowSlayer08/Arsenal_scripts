#!/usr/bin/env python3
"""severity.py — one authoritative severity + score model for the whole toolkit.

Every analyser emits bare `problems[]` strings; this is the single place that
turns a finding into a severity + a 0–10 (CVSS-anchored) score, so report.sh,
the graph exporter, the webapp and Mimir/Crucible all rank findings the same way
instead of each re-deriving it. Pure derivation — no network, no side effects.

  from severity import classify
  classify("redis: NO AUTHENTICATION - any client can run commands")
    -> {"severity": "critical", "score": 9.8, "basis": "keyword:no authentication"}

CLI:  python3 severity.py "some finding text"   ->  critical\t9.8
"""
import re, sys

# ordered: first match wins. (regex, severity, score, label)
_RULES = [
    (r"\[critical\]|no auth|no-auth|unauthenticated access|anonymous .*writ|writable|"
     r"blank[- ]?password|empty password|default cred|eternalblue|ms17-010|smbghost|"
     r"remote code|\brce\b|zerologon|log4shell|proxyshell|known.?exploited|cisa.?kev|"
     r"\bkev\b|introspection enabled|/etc/passwd signature|lfi indicator", "critical", 9.5, "critical"),
    (r"\[high\]|expired|heartbleed|ticketbleed|roca|logjam|poodle|ccs injection|terrapin|"
     r"smbv1|signing not required|null session|open relay|takeover|dangling cname|"
     r"as-rep|kerberoast|xss indicator|sql-error indicator|ssti indicator|open-redirect|"
     r"weak public key|weak ec key|hostname mismatch|exposed sensitive|\.git|\.env|"
     r"axfr|zone transfer|p=none|sqli|cleartext http|graphql introspection|api spec exposed|"
     r"idor indicator|broken access control|cwe-639|"
     r"cross-origin data theft|origin-validation bypass", "high", 7.5, "high"),
    (r"\[medium\]|weak|deprecated|self-signed|no forward secrecy|no pfs|sweet32|rc4|"
     r"missing (hsts|content-security|x-frame|strict-transport)|cors:?\s*reflects|"
     r"version disclosure|insecure renegotiation|compression|crime|v3 not detected|"
     r"soft.?404|clickjacking|mixed content|dmarc|spf|dkim|caa|dnssec", "medium", 5.0, "medium"),
    (r"\[low\]|missing (x-content-type|referrer-policy|permissions-policy)|"
     r"disclos|not set|no rua|no caa|no samesite|no httponly|banner|info:", "low", 3.0, "low"),
]


def classify(text, cve_rows=None):
    """Return {severity, score, basis}. cve_rows (optional list of dicts with
    cvss/kev/epss) lets a CVE finding inherit its real CVSS + a KEV bump."""
    t = (text or "").strip().lower()
    # a CVE line with structured data: trust its CVSS, bump for KEV/high-EPSS
    if cve_rows:
        best = max((r.get("cvss") or 0) for r in cve_rows)
        kev = any(r.get("kev") for r in cve_rows)
        score = max(best, 9.0 if kev else 0)
        sev = ("critical" if score >= 9 else "high" if score >= 7 else
               "medium" if score >= 4 else "low" if score > 0 else "info")
        return {"severity": sev, "score": round(score, 1), "basis": "cvss" + ("+kev" if kev else "")}
    m = re.search(r"cvss\s*([0-9]+(?:\.[0-9]+)?)", t)
    if m:
        score = float(m.group(1))
        sev = ("critical" if score >= 9 else "high" if score >= 7 else
               "medium" if score >= 4 else "low" if score > 0 else "info")
        bump = "+kev" if "kev" in t else ""
        if bump and sev not in ("critical", "high"):
            sev, score = "high", max(score, 7.5)
        return {"severity": sev, "score": round(score, 1), "basis": "cvss-string" + bump}
    for rx, sev, score, label in _RULES:
        if re.search(rx, t):
            return {"severity": sev, "score": score, "basis": "keyword:" + label}
    return {"severity": "info", "score": 0.0, "basis": "default"}


_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def rank(severity):
    return _ORDER.get(severity, 5)


if __name__ == "__main__":
    r = classify(" ".join(sys.argv[1:]))
    print("%s\t%s\t%s" % (r["severity"], r["score"], r["basis"]))
