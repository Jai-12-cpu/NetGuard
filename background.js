// ============================================================
//  SafeGuard Chrome Extension — background.js
//  YOUR JOB: This is the entire backend logic
//  Flow: popup asks → you fetch APIs → you return score
// ============================================================

// ── STEP 1: API KEYS (get these for free, see comments) ──
// Google Safe Browsing: https://developers.google.com/safe-browsing
// VirusTotal: sign up at virustotal.com → API keys section
const GOOGLE_API_KEY   = "AIzaSyB6XpJUIxozQF8MQQGiAhhKwUNDuKJDaik";
const VIRUSTOTAL_KEY   = "12e6bef52710a2f1e333ab0fa10efb554da730b2e52e60605f2f227a24aaa871";

// ── STEP 2: LISTEN FOR MESSAGES FROM POPUP ──
// When your friend's popup.html asks for a check, this fires
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "checkURL") {
    const url = request.url;

    // Run all checks in parallel (faster)
    checkWebsiteSafety(url)
      .then(result => sendResponse({ success: true, data: result }))
      .catch(err  => sendResponse({ success: false, error: err.message }));

    // IMPORTANT: return true so Chrome waits for async response
    return true;
  }
});

// ── STEP 3: MAIN FUNCTION — runs all checks, builds score ──
async function checkWebsiteSafety(url) {
  // Run all checks at the same time
  const [googleResult, virusTotalResult, domainResult, sslResult] =
    await Promise.allSettled([
      checkGoogleSafeBrowsing(url),
      checkVirusTotal(url),
      checkDomainAge(url),
      checkSSL(url),
    ]);

  // Pull values out (handle any that failed gracefully)
  const google     = googleResult.status     === "fulfilled" ? googleResult.value     : null;
  const virusTotal = virusTotalResult.status === "fulfilled" ? virusTotalResult.value : null;
  const domain     = domainResult.status     === "fulfilled" ? domainResult.value     : null;
  const ssl        = sslResult.status        === "fulfilled" ? sslResult.value        : null;

  // Build the final result object
  const score  = calculateRiskScore(google, virusTotal, domain, ssl);
  const rating = getRating(score); // "SAFE", "SUSPICIOUS", or "DANGEROUS"

  return {
    url,
    score,       // 0 (safe) to 100 (dangerous)
    rating,      // "SAFE" | "SUSPICIOUS" | "DANGEROUS"
    checks: {
      googleSafeBrowsing: google,
      virusTotal:         virusTotal,
      domainAge:          domain,
      ssl:                ssl,
    },
    timestamp: new Date().toISOString(),
  };
}

// ── CHECK 1: GOOGLE SAFE BROWSING ──
// Checks against Google's database of millions of known bad URLs
// Free — 10,000 requests/day
async function checkGoogleSafeBrowsing(url) {
  const endpoint =
    `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${GOOGLE_API_KEY}`;

  const body = {
    client: { clientId: "safeguard-extension", clientVersion: "1.0" },
    threatInfo: {
      threatTypes:      ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
      platformTypes:    ["ANY_PLATFORM"],
      threatEntryTypes: ["URL"],
      threatEntries:    [{ url }],
    },
  };

  const res  = await fetch(endpoint, {
    method:  "POST",
    headers: { "Content-Type": "application/json" },
    body:    JSON.stringify(body),
  });
  const data = await res.json();

  // If matches exist → threat found
  const isThreat = data.matches && data.matches.length > 0;

  return {
    safe:        !isThreat,
    threatTypes: isThreat ? data.matches.map(m => m.threatType) : [],
    label:       isThreat ? "⚠️ Known threat detected" : "✅ Not in threat database",
  };
}

// ── CHECK 2: VIRUSTOTAL ──
// Scans URL against 70+ antivirus engines
// Free tier: 4 requests/min, 500/day
async function checkVirusTotal(url) {
  // VirusTotal needs base64url-encoded URL
  const urlId = btoa(url).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const res  = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
    headers: { "x-apikey": VIRUSTOTAL_KEY },
  });

  if (res.status === 404) {
    // URL not in database yet — submit it for scanning
    return await submitAndScanVirusTotal(url);
  }

  const data  = await res.json();
  const stats = data.data?.attributes?.last_analysis_stats || {};

  const malicious  = stats.malicious  || 0;
  const suspicious = stats.suspicious || 0;
  const total      = Object.values(stats).reduce((a, b) => a + b, 0);

  return {
    safe:       malicious === 0 && suspicious === 0,
    malicious,
    suspicious,
    total,
    label: malicious > 0
      ? `🔴 ${malicious}/${total} engines flagged as malicious`
      : suspicious > 0
      ? `🟡 ${suspicious}/${total} engines flagged as suspicious`
      : `✅ Clean (0/${total} engines flagged)`,
  };
}

// Submit new URL to VirusTotal if not cached
async function submitAndScanVirusTotal(url) {
  const formData = new FormData();
  formData.append("url", url);

  await fetch("https://www.virustotal.com/api/v3/urls", {
    method:  "POST",
    headers: { "x-apikey": VIRUSTOTAL_KEY },
    body:    formData,
  });

  // Return unknown since scan takes time
  return {
    safe:      null,
    malicious: 0,
    suspicious: 0,
    total:     0,
    label:     "⏳ URL submitted for scan — check back in a moment",
  };
}

// ── CHECK 3: DOMAIN AGE ──
// New domains (< 6 months) are a major red flag for phishing
// Uses WHOIS API — free tier at whoisfreaks.com or similar
async function checkDomainAge(url) {
  try {
    const domain = new URL(url).hostname.replace("www.", "");

    // Using whoisfreaks free API (sign up for free key)
    // Alternative: jsonwhois.com, whoisxml API
    const res  = await fetch(
      `https://api.whoisfreaks.com/v1.0/whois?apiKey=361d93175ec64b67855181a8f514e85f&whois=live&domainName=${domain}`
    );
    const data = await res.json();

    const createdDate = data.create_date || data.creation_date;
    if (!createdDate) {
      return { safe: null, ageMonths: null, label: "⚪ Domain age unknown" };
    }

    const created   = new Date(createdDate);
    const now       = new Date();
    const ageMonths = Math.floor((now - created) / (1000 * 60 * 60 * 24 * 30));

    const safe = ageMonths >= 6;

    return {
      safe,
      ageMonths,
      created: created.toDateString(),
      label: ageMonths < 1
        ? `🔴 Domain created ${ageMonths} days ago — very new, high risk`
        : ageMonths < 6
        ? `🟡 Domain is ${ageMonths} months old — relatively new`
        : `✅ Domain is ${ageMonths} months old — established`,
    };
  } catch {
    return { safe: null, ageMonths: null, label: "⚪ Could not check domain age" };
  }
}

// ── CHECK 4: SSL CERTIFICATE ──
// Checks if site uses HTTPS (basic but important)
// Note: HTTPS alone doesn't mean safe, but HTTP is always a red flag
async function checkSSL(url) {
  const isHttps   = url.startsWith("https://");
  const hasWWW    = url.includes("www.");

  // Check for suspicious URL patterns (phishing indicators)
  const suspicious = checkSuspiciousPatterns(url);

  return {
    safe:    isHttps && !suspicious.found,
    isHttps,
    suspicious,
    label: !isHttps
      ? "🔴 No SSL — connection is not encrypted (HTTP)"
      : suspicious.found
      ? `🟡 HTTPS but suspicious URL pattern: ${suspicious.reason}`
      : "✅ HTTPS — connection is encrypted",
  };
}

// ── HELPER: SUSPICIOUS URL PATTERNS ──
// Catches common phishing tricks
function checkSuspiciousPatterns(url) {
  const patterns = [
    { regex: /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/,         reason: "IP address used instead of domain name" },
    { regex: /@/,                                             reason: "@ symbol in URL (classic phishing trick)" },
    { regex: /paypa[^l]|g00gle|arnazon|micros0ft/i,          reason: "Misspelled brand name (typosquatting)" },
    { regex: /https?:\/\/[^/]{50,}/,                         reason: "Extremely long domain (suspicious)" },
    { regex: /\.(tk|ml|ga|cf|gq)$/i,                        reason: "Free TLD commonly used in phishing" },
    { regex: /login|signin|verify|secure|account.*\.(com|net)\/.*\.(php|asp)/i, reason: "Suspicious login page pattern" },
  ];

  for (const p of patterns) {
    if (p.regex.test(url)) {
      return { found: true, reason: p.reason };
    }
  }

  return { found: false, reason: null };
}

// ── SCORE CALCULATOR ──
// Takes all check results → outputs 0-100 risk score
// 0  = completely safe
// 100 = definitely dangerous
function calculateRiskScore(google, virusTotal, domain, ssl) {
  let score = 0;

  // Google Safe Browsing — heavy weight (known threat = very dangerous)
  if (google) {
    if (!google.safe) score += 60;
  }

  // VirusTotal — heavy weight
  if (virusTotal && virusTotal.malicious != null) {
    if (virusTotal.malicious >= 5)       score += 40;
    else if (virusTotal.malicious >= 1)  score += 25;
    else if (virusTotal.suspicious >= 3) score += 10;
  }

  // Domain age — medium weight
  if (domain && domain.ageMonths != null) {
    if (domain.ageMonths < 1)       score += 20;
    else if (domain.ageMonths < 6)  score += 10;
  }

  // SSL — lower weight (HTTP is bad but not always malicious)
  if (ssl) {
    if (!ssl.isHttps)           score += 15;
    if (ssl.suspicious?.found)  score += 10;
  }

  // Cap at 100
  return Math.min(score, 100);
}

// ── RATING FROM SCORE ──
function getRating(score) {
  if (score >= 50) return "DANGEROUS";
  if (score >= 20) return "SUSPICIOUS";
  return "SAFE";
}

// ── UTILITY: GET CURRENT TAB URL ──
// Your friend's popup can use this to get the active tab URL
// Or you can expose it via message
async function getCurrentTabURL() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.url || null;
}
