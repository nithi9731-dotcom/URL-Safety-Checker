const net = require('node:net');

const MAX_URL_LENGTH = 4096;

const DISALLOWED_SCHEMES = [
  'javascript:',
  'data:',
  'vbscript:',
  'file:',
  'ftp:',
  'blob:',
  'about:',
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'adf.ly',
  'tiny.cc',
  'rebrand.ly',
  'cutt.ly',
  'shorturl.at',
  'rb.gy',
  'v.gd',
  'lnkd.in',
  'bit.do',
  'soo.gd',
  's.id',
  'bl.ink',
  'short.io',
  'clck.ru',
  't.ly',
  'x.co',
  'u.to',
  'tiny.one',
  'snip.ly',
]);

const SUSPICIOUS_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'click',
  'loan',
  'work',
  'zip',
  'mov',
  'cam',
  'icu',
  'buzz',
  'surf',
  'monster',
  'rest',
  'fit',
  'cfd',
  'sbs',
  'country',
  'kim',
  'men',
  'party',
  'review',
]);

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.in',
  'org.in',
  'net.in',
  'co.jp',
  'ne.jp',
  'com.br',
  'com.mx',
  'co.za',
  'com.sg',
  'com.hk',
  'co.kr',
  'com.tr',
  'co.nz',
]);

const CREDENTIAL_KEYWORDS = [
  'login',
  'signin',
  'sign-in',
  'log-in',
  'verify',
  'verification',
  'update',
  'confirm',
  'password',
  'passcode',
  'credential',
  'authenticate',
  'unlock',
  'recover',
  'restore',
  'suspend',
  'suspended',
  'security-check',
  'webscr',
  'billing',
  'invoice',
  'wallet',
  'seed-phrase',
  'mnemonic',
  'claim',
  'airdrop',
];

const URGENCY_KEYWORDS = [
  'urgent',
  'immediate',
  'action-required',
  'expire',
  'expired',
  'limited-time',
  'reward',
  'prize',
  'winner',
];

const BRAND_TARGETS = [
  { brand: 'paypal', officialDomains: ['paypal.com', 'paypal.me'] },
  { brand: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'icloud', officialDomains: ['icloud.com', 'apple.com'] },
  {
    brand: 'microsoft',
    officialDomains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'azure.com'],
  },
  { brand: 'office365', officialDomains: ['office.com', 'microsoft.com'] },
  { brand: 'outlook', officialDomains: ['outlook.com', 'microsoft.com', 'live.com'] },
  { brand: 'google', officialDomains: ['google.com', 'googleapis.com', 'youtube.com'] },
  { brand: 'gmail', officialDomains: ['gmail.com', 'google.com'] },
  {
    brand: 'amazon',
    officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amazon.de', 'amazon.ca', 'aws.amazon.com'],
  },
  { brand: 'netflix', officialDomains: ['netflix.com'] },
  { brand: 'facebook', officialDomains: ['facebook.com', 'fb.com', 'meta.com'] },
  { brand: 'instagram', officialDomains: ['instagram.com', 'meta.com'] },
  { brand: 'whatsapp', officialDomains: ['whatsapp.com', 'meta.com'] },
  { brand: 'chase', officialDomains: ['chase.com'] },
  { brand: 'wellsfargo', officialDomains: ['wellsfargo.com'] },
  { brand: 'bankofamerica', officialDomains: ['bankofamerica.com'] },
  { brand: 'citibank', officialDomains: ['citi.com', 'citibank.com'] },
  { brand: 'dhl', officialDomains: ['dhl.com'] },
  { brand: 'fedex', officialDomains: ['fedex.com'] },
  { brand: 'coinbase', officialDomains: ['coinbase.com'] },
  { brand: 'binance', officialDomains: ['binance.com', 'binance.us'] },
  { brand: 'metamask', officialDomains: ['metamask.io'] },
  { brand: 'docusign', officialDomains: ['docusign.com', 'docusign.net'] },
  { brand: 'dropbox', officialDomains: ['dropbox.com'] },
];

const TYPOSQUAT_PATTERNS = [
  { regex: /paypa[1l!]/i, mimics: 'paypal' },
  { regex: /g[0o]{2}g[1l]e/i, mimics: 'google' },
  { regex: /micr[0o]s[0o]ft/i, mimics: 'microsoft' },
  { regex: /amaz[0o]n/i, mimics: 'amazon' },
  { regex: /app[1l]e/i, mimics: 'apple' },
  { regex: /netf[1l]ix/i, mimics: 'netflix' },
  { regex: /faceb[0o]{2}k/i, mimics: 'facebook' },
  { regex: /c[0o]inbase/i, mimics: 'coinbase' },
];

const DANGEROUS_EXTENSIONS_REGEX =
  /\.(exe|scr|bat|cmd|vbs|ps1|msi|apk|dmg|iso|jar|hta)(\?|$)/i;
const DOUBLE_EXTENSION_REGEX =
  /\.(pdf|doc|docx|xls|xlsx|jpg|png|txt|html)\.(exe|scr|bat|js|vbs|zip|rar)(\?|$)/i;

/**
 * Validates and parses a user-supplied URL string without making any network request.
 */
function validateAndParseUrl(rawInput) {
  if (typeof rawInput !== 'string') {
    return { valid: false, error: 'URL must be a text string.' };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, error: 'Please enter a URL to analyze.' };
  }

  if (trimmed.length > MAX_URL_LENGTH) {
    return {
      valid: false,
      error: `URL exceeds the maximum supported length of ${MAX_URL_LENGTH} characters.`,
    };
  }

  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) {
    return {
      valid: false,
      error: 'URL contains whitespace or invalid control characters.',
    };
  }

  const lower = trimmed.toLowerCase();
  const disallowed = DISALLOWED_SCHEMES.find((scheme) => lower.startsWith(scheme));
  if (disallowed) {
    return {
      valid: false,
      error: `Unsupported or unsafe URL scheme "${disallowed}". Only http:// and https:// URLs can be inspected.`,
    };
  }

  if (!/^https?:\/\//i.test(trimmed)) {
    return {
      valid: false,
      error: 'URL must start with http:// or https:// (for example, https://example.com).',
    };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      error: 'Invalid URL syntax. Please verify the address format and try again.',
    };
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return {
      valid: false,
      error: 'Only http:// and https:// protocols are supported.',
    };
  }

  const rawHostname = parsed.hostname.toLowerCase();
  if (!rawHostname) {
    return { valid: false, error: 'URL is missing a valid hostname.' };
  }

  const cleanHostForIp = rawHostname.replace(/^\[|\]$/g, '');
  const isNativeIp = net.isIP(cleanHostForIp) !== 0;
  const isObfuscatedNumericIp =
    /^\d+$/.test(rawHostname) || /^0x[0-9a-f]+(\.0x[0-9a-f]+|\.\d+)*$/i.test(rawHostname);

  if (!isNativeIp && !isObfuscatedNumericIp) {
    if (rawHostname !== 'localhost' && !rawHostname.includes('.')) {
      return {
        valid: false,
        error: 'Hostname must include a valid top-level domain (e.g., .com, .org) or be an IP address.',
      };
    }

    const labels = rawHostname.split('.');
    const hasEmptyLabel = labels.some((label) => !label || label.length > 63);
    const hasInvalidLabelChars = labels.some((label) => !/^[a-z0-9-]+$/i.test(label));
    if (hasEmptyLabel || hasInvalidLabelChars) {
      return {
        valid: false,
        error: 'Hostname contains malformed domain labels.',
      };
    }
  }

  return { valid: true, parsed, trimmed };
}

/**
 * Splits a hostname into registrable domain, TLD, and subdomain labels.
 */
function extractDomainStructure(hostname, isIpAddress) {
  if (isIpAddress || hostname === 'localhost') {
    return {
      registrableDomain: hostname,
      tld: '',
      subdomains: [],
      subdomainCount: 0,
    };
  }

  const labels = hostname.split('.');
  if (labels.length <= 2) {
    return {
      registrableDomain: hostname,
      tld: labels[labels.length - 1] || '',
      subdomains: [],
      subdomainCount: 0,
    };
  }

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  const usesMultiPartSuffix = MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3;
  const rootLabelCount = usesMultiPartSuffix ? 3 : 2;

  const registrableDomain = labels.slice(-rootLabelCount).join('.');
  const subdomains = labels.slice(0, -rootLabelCount);
  const tld = labels[labels.length - 1];

  return {
    registrableDomain,
    tld,
    subdomains,
    subdomainCount: subdomains.length,
  };
}

/**
 * Checks whether a hostname matches a domain or is a direct subdomain of it.
 */
function matchesDomainOrSubdomain(hostname, domain) {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

/**
 * Performs static, rule-based heuristic analysis on a URL without visiting or fetching it.
 */
function analyzeUrl(rawInput) {
  const validation = validateAndParseUrl(rawInput);
  if (!validation.valid) {
    const err = new Error(validation.error);
    err.statusCode = 400;
    err.isValidationError = true;
    throw err;
  }

  const { parsed, trimmed } = validation;
  const hostname = parsed.hostname.toLowerCase();
  const cleanHostForIp = hostname.replace(/^\[|\]$/g, '');
  const isNativeIp = net.isIP(cleanHostForIp) !== 0;
  const isObfuscatedIp =
    !isNativeIp &&
    (/^\d+$/.test(hostname) || /^0x[0-9a-f]+(\.0x[0-9a-f]+|\.\d+)*$/i.test(hostname));
  const isIpAddress = isNativeIp || isObfuscatedIp;

  const domainInfo = extractDomainStructure(hostname, isIpAddress);
  const fullPathAndQuery = `${parsed.pathname}${parsed.search}${parsed.hash}`.toLowerCase();
  const fullNormalized = parsed.href;
  const urlLength = trimmed.length;
  const queryLength = parsed.search ? parsed.search.length : 0;

  const findings = [];
  const passedChecks = [];

  const addFinding = (ruleId, category, title, severity, points, description, evidence = '') => {
    findings.push({ ruleId, category, title, severity, points, description, evidence });
  };

  const addPassed = (ruleId, category, title, description) => {
    passedChecks.push({ ruleId, category, title, description });
  };

  // 1. HTTPS Protocol & Port Check
  const isHttps = parsed.protocol === 'https:';
  if (isHttps) {
    addPassed(
      'HTTPS_PRESENT',
      'Transport Security',
      'HTTPS Protocol Used',
      'The URL specifies HTTPS, which encrypts data in transit between browser and server.'
    );
  } else {
    addFinding(
      'NO_HTTPS',
      'Transport Security',
      'Unencrypted HTTP Protocol',
      'medium',
      18,
      'This URL uses plain HTTP instead of HTTPS. Sensitive inputs or credentials could be intercepted, and disposable phishing sites often omit TLS.',
      parsed.protocol
    );
  }

  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    addFinding(
      'NON_STANDARD_PORT',
      'Transport Security',
      'Non-Standard Network Port',
      'medium',
      12,
      `The URL targets custom port :${parsed.port} instead of standard web ports (80/443), which is uncommon for legitimate public sites.`,
      `:${parsed.port}`
    );
  }

  // 2. IP Address-Based URL Detection
  if (isIpAddress) {
    addFinding(
      'IP_ADDRESS_HOST',
      'Host & Domain',
      'Raw or Obfuscated IP Address Used Instead of Domain',
      'high',
      32,
      'Legitimate public services rarely ask users to visit a bare IP address. Attackers use IP hosts (including integer/hex forms) to evade domain reputation checks.',
      hostname
    );
  } else {
    addPassed(
      'DOMAIN_BASED_HOST',
      'Host & Domain',
      'Standard Domain Name Used',
      'The URL resolves through a domain name rather than a raw IP address.'
    );
  }

  // 3. URL Shortener Detection
  const isShortener =
    URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(domainInfo.registrableDomain);
  if (isShortener) {
    addFinding(
      'URL_SHORTENER',
      'Obfuscation',
      'URL Shortener Detected',
      'medium',
      22,
      'This URL uses a link-shortening service that hides the true destination domain. Because this tool does not visit or follow redirects, the final target cannot be verified.',
      domainInfo.registrableDomain
    );
  } else {
    addPassed(
      'NO_SHORTENER',
      'Obfuscation',
      'No URL Shortener Detected',
      'The link points directly to its stated domain without a known URL shortening proxy.'
    );
  }

  // 4. Suspicious Domain Checks (TLD, Punycode, @ Userinfo, Hyphens, Typosquatting)
  if (domainInfo.tld && SUSPICIOUS_TLDS.has(domainInfo.tld)) {
    addFinding(
      'SUSPICIOUS_TLD',
      'Host & Domain',
      'High-Risk Top-Level Domain (TLD)',
      'medium',
      18,
      `The ".${domainInfo.tld}" TLD is frequently abused in phishing and spam campaigns due to low registration barriers.`,
      `.${domainInfo.tld}`
    );
  } else if (!isIpAddress && domainInfo.tld) {
    addPassed(
      'STANDARD_TLD',
      'Host & Domain',
      'Standard Top-Level Domain',
      `The top-level domain ".${domainInfo.tld}" is not on the high-abuse TLD heuristic list.`
    );
  }

  const hasPunycode = hostname.split('.').some((label) => label.startsWith('xn--'));
  if (hasPunycode) {
    addFinding(
      'PUNYCODE_HOMOGRAPH',
      'Host & Domain',
      'Punycode / Internationalized Domain (Homograph Risk)',
      'high',
      24,
      'The hostname contains "xn--" Punycode encoding, which can be used in IDN homograph attacks to visually mimic trusted brands using lookalike characters.',
      hostname
    );
  }

  const hasUserInfoAt = Boolean(parsed.username || parsed.password) || /\/\/[^/]*@/.test(trimmed);
  if (hasUserInfoAt) {
    addFinding(
      'AT_SYMBOL_OBFUSCATION',
      'Obfuscation',
      'Embedded "@" Credential / Authority Trick',
      'critical',
      28,
      'The URL contains an "@" sign before the path. Browsers treat text before "@" as a username and actually navigate to the domain after "@".',
      parsed.username ? `${parsed.username}@${hostname}` : hostname
    );
  }

  const domainHyphens = (domainInfo.registrableDomain.match(/-/g) || []).length;
  const hostnameHyphens = (hostname.match(/-/g) || []).length;
  if (domainHyphens >= 3 || hostnameHyphens >= 4) {
    addFinding(
      'EXCESSIVE_HYPHENS',
      'Host & Domain',
      'Excessive Hyphens in Domain',
      'medium',
      14,
      'Multiple hyphens in a domain name are a common pattern in lookalike phishing domains (e.g., secure-login-verify-account.com).',
      hostname
    );
  }

  const matchedTyposquat = TYPOSQUAT_PATTERNS.find(
    ({ regex, mimics }) => regex.test(hostname) && !hostname.includes(mimics)
  );
  if (matchedTyposquat) {
    addFinding(
      'TYPOSQUAT_LEETSPEAK',
      'Phishing Heuristics',
      'Potential Typosquatting / Character Substitution',
      'high',
      25,
      `The hostname appears to substitute digits or lookalike characters to mimic "${matchedTyposquat.mimics}".`,
      hostname
    );
  }

  // 5. Multiple Subdomain Detection
  const effectiveSubdomains = domainInfo.subdomains.filter((s) => s !== 'www');
  if (domainInfo.subdomainCount >= 4 || effectiveSubdomains.length >= 3) {
    addFinding(
      'EXCESSIVE_SUBDOMAINS',
      'Host & Domain',
      'Excessive Subdomain Layering',
      'high',
      24,
      `Detected ${domainInfo.subdomainCount} subdomain levels before "${domainInfo.registrableDomain}". Attackers stack subdomains (e.g., login.paypal.com.attacker.xyz) to disguise the true registrable domain.`,
      domainInfo.subdomains.join('.')
    );
  } else if (domainInfo.subdomainCount === 3 || effectiveSubdomains.length === 2) {
    addFinding(
      'MULTIPLE_SUBDOMAINS',
      'Host & Domain',
      'Multiple Subdomains Detected',
      'medium',
      14,
      `Detected ${domainInfo.subdomainCount} subdomain levels before "${domainInfo.registrableDomain}". Verify that the rightmost registrable domain matches the organization you expect.`,
      domainInfo.subdomains.join('.')
    );
  } else {
    addPassed(
      'NORMAL_SUBDOMAIN_DEPTH',
      'Host & Domain',
      'Normal Subdomain Depth',
      'The hostname uses a standard subdomain structure.'
    );
  }

  // 6. Unusual URL Length & Query Obfuscation Detection
  if (urlLength > 150) {
    addFinding(
      'SEVERE_URL_LENGTH',
      'Obfuscation',
      'Unusually Long URL (> 150 Characters)',
      'high',
      20,
      `This URL is ${urlLength} characters long. Very long URLs are commonly used to hide suspicious parameters or push the real domain out of view.`,
      `${urlLength} chars`
    );
  } else if (urlLength > 100) {
    addFinding(
      'HIGH_URL_LENGTH',
      'Obfuscation',
      'Long URL (> 100 Characters)',
      'medium',
      14,
      `This URL is ${urlLength} characters long, exceeding typical navigation URL lengths.`,
      `${urlLength} chars`
    );
  } else if (urlLength > 75) {
    addFinding(
      'ELEVATED_URL_LENGTH',
      'Obfuscation',
      'Elevated URL Length (> 75 Characters)',
      'low',
      8,
      `This URL is ${urlLength} characters long, slightly longer than average web links.`,
      `${urlLength} chars`
    );
  } else {
    addPassed(
      'NORMAL_URL_LENGTH',
      'Obfuscation',
      'Normal URL Length',
      `URL length (${urlLength} characters) is within normal bounds.`
    );
  }

  if (queryLength > 80) {
    addFinding(
      'LONG_QUERY_STRING',
      'Obfuscation',
      'Oversized Query String',
      'low',
      8,
      `Query parameters span ${queryLength} characters, which can obscure tracking payloads or redirect targets.`,
      `${queryLength} chars`
    );
  }

  const percentEncodedCount = (trimmed.match(/%[0-9a-f]{2}/gi) || []).length;
  if (percentEncodedCount >= 5) {
    addFinding(
      'HEAVY_PERCENT_ENCODING',
      'Obfuscation',
      'Heavy URL Percent-Encoding',
      'medium',
      12,
      `Detected ${percentEncodedCount} percent-encoded byte sequences, which can be used to mask keywords or bypass filters.`,
      `${percentEncodedCount} encoded tokens`
    );
  }

  // 7. Suspicious Keyword & Brand Impersonation Detection
  const matchedCredKeywordsHost = CREDENTIAL_KEYWORDS.filter((kw) => hostname.includes(kw));
  const matchedCredKeywordsPath = CREDENTIAL_KEYWORDS.filter(
    (kw) => !matchedCredKeywordsHost.includes(kw) && fullPathAndQuery.includes(kw)
  );
  const allMatchedCredKeywords = [...matchedCredKeywordsHost, ...matchedCredKeywordsPath];

  if (matchedCredKeywordsHost.length > 0) {
    const pts = Math.min(24, 14 + (matchedCredKeywordsHost.length - 1) * 5);
    addFinding(
      'SENSITIVE_KEYWORDS_IN_HOST',
      'Phishing Heuristics',
      'Sensitive Account Keywords in Hostname',
      'high',
      pts,
      `The hostname itself contains account/security action terms (${matchedCredKeywordsHost.join(', ')}), a frequent trait of fabricated phishing domains.`,
      matchedCredKeywordsHost.join(', ')
    );
  } else if (matchedCredKeywordsPath.length > 0) {
    const pts = Math.min(14, 6 + (matchedCredKeywordsPath.length - 1) * 3);
    addFinding(
      'SENSITIVE_KEYWORDS_IN_PATH',
      'Phishing Heuristics',
      'Sensitive Account Keywords in Path/Query',
      'low',
      pts,
      `The path or query contains account-related keywords (${matchedCredKeywordsPath.join(', ')}). Ensure the domain is genuinely owned by the service before entering credentials.`,
      matchedCredKeywordsPath.join(', ')
    );
  } else {
    addPassed(
      'NO_SUSPICIOUS_KEYWORDS',
      'Phishing Heuristics',
      'No High-Risk Phishing Keywords Detected',
      'No common credential-harvesting or urgency terms were detected.'
    );
  }

  const matchedUrgency = URGENCY_KEYWORDS.filter(
    (kw) => hostname.includes(kw) || fullPathAndQuery.includes(kw)
  );
  if (matchedUrgency.length > 0) {
    addFinding(
      'URGENCY_LURE_KEYWORDS',
      'Phishing Heuristics',
      'Social-Engineering Urgency Keywords',
      'medium',
      12,
      `Detected urgency or reward lure keywords (${matchedUrgency.join(', ')}), commonly used to pressure victims into acting quickly.`,
      matchedUrgency.join(', ')
    );
  }

  // Brand impersonation check
  const userInfoLower = `${parsed.username || ''} ${parsed.password || ''}`.toLowerCase();
  const impersonatedBrands = [];
  for (const target of BRAND_TARGETS) {
    const mentionsBrandInHost = hostname.includes(target.brand);
    const mentionsBrandInUserInfo = userInfoLower.includes(target.brand);
    const mentionsBrandInPath = fullPathAndQuery.includes(target.brand);
    if (!mentionsBrandInHost && !mentionsBrandInUserInfo && !mentionsBrandInPath) continue;

    const isOfficial = target.officialDomains.some((official) =>
      matchesDomainOrSubdomain(hostname, official)
    );
    if (!isOfficial) {
      impersonatedBrands.push({
        brand: target.brand,
        inHost: mentionsBrandInHost || mentionsBrandInUserInfo,
        officialDomains: target.officialDomains,
      });
    }
  }

  if (impersonatedBrands.length > 0) {
    const inHost = impersonatedBrands.some((b) => b.inHost);
    const brandNames = impersonatedBrands.map((b) => b.brand).join(', ');
    addFinding(
      'BRAND_IMPERSONATION',
      'Phishing Heuristics',
      'Potential Brand Impersonation Detected',
      inHost ? 'critical' : 'high',
      inHost ? 30 : 20,
      `The URL references well-known brand(s) (${brandNames}) while resolving to "${domainInfo.registrableDomain}", which does not match their official domain(s).`,
      `${brandNames} -> ${domainInfo.registrableDomain}`
    );
  }

  // 8. Suspicious Payload / Redirect Patterns in Path or Query
  if (DOUBLE_EXTENSION_REGEX.test(parsed.pathname)) {
    addFinding(
      'DOUBLE_FILE_EXTENSION',
      'Malware Heuristics',
      'Masqueraded Double File Extension',
      'critical',
      28,
      'The URL path ends with a disguised double extension (such as .pdf.exe), a classic malware delivery technique.',
      parsed.pathname
    );
  } else if (DANGEROUS_EXTENSIONS_REGEX.test(parsed.pathname)) {
    addFinding(
      'EXECUTABLE_DOWNLOAD_PATH',
      'Malware Heuristics',
      'Direct Executable or Script File Link',
      'high',
      22,
      'The URL points directly to an executable, installer, or script file. Only download executables from verified official sources.',
      parsed.pathname
    );
  }

  const hasOpenRedirectPattern =
    /[?&](redirect|url|next|return|dest|target|continue|goto|out)=(https?%3a|https?:\/\/)/i.test(
      parsed.search
    );
  if (hasOpenRedirectPattern) {
    addFinding(
      'NESTED_URL_REDIRECT_PARAM',
      'Obfuscation',
      'Nested Redirect URL in Query Parameters',
      'medium',
      14,
      'The query string embeds another full HTTP/HTTPS URL, which may indicate an open-redirect bounce link.',
      parsed.search.slice(0, 100)
    );
  }

  // 9. Compound Rule-Based Phishing Correlation
  const hasSensitiveKeywords = allMatchedCredKeywords.length > 0;
  if (!isHttps && hasSensitiveKeywords) {
    addFinding(
      'COMPOUND_HTTP_LOGIN',
      'Phishing Heuristics',
      'Compound Risk: Unencrypted HTTP with Credential Keywords',
      'high',
      14,
      'Combining plain HTTP with login/verification keywords strongly correlates with credential phishing sites.',
      `${parsed.protocol} + ${allMatchedCredKeywords[0]}`
    );
  }

  if (isIpAddress && hasSensitiveKeywords) {
    addFinding(
      'COMPOUND_IP_LOGIN',
      'Phishing Heuristics',
      'Compound Risk: IP Host with Credential Keywords',
      'critical',
      16,
      'Serving a login or account-verification path from a raw IP address is a strong phishing indicator.',
      `${hostname} + ${allMatchedCredKeywords[0]}`
    );
  }

  if (
    impersonatedBrands.length > 0 &&
    (hasSensitiveKeywords || SUSPICIOUS_TLDS.has(domainInfo.tld) || domainInfo.subdomainCount >= 3)
  ) {
    addFinding(
      'COMPOUND_BRAND_PHISHING',
      'Phishing Heuristics',
      'Compound Risk: Brand Impersonation + Phishing Signals',
      'critical',
      16,
      'Brand mismatch combined with sensitive keywords, high-risk TLD, or deep subdomain layering indicates high phishing likelihood.',
      domainInfo.registrableDomain
    );
  }

  // 10. Risk Score Calculation (0-100) & Classification
  const rawScore = findings.reduce((sum, item) => sum + item.points, 0);
  const riskScore = Math.min(100, Math.max(0, rawScore));

  let classification = 'Safe';
  if (riskScore >= 65) {
    classification = 'Dangerous';
  } else if (riskScore >= 30) {
    classification = 'Suspicious';
  }

  // 11. Executive Summary & Recommendations
  let summary;
  if (classification === 'Safe') {
    summary =
      findings.length === 0
        ? 'No heuristic risk indicators were triggered. The URL structure appears clean, though static analysis cannot guarantee destination safety.'
        : `Low heuristic risk (${riskScore}/100). Minor observations were noted, with no strong phishing or malware patterns detected.`;
  } else if (classification === 'Suspicious') {
    summary = `Moderate heuristic risk (${riskScore}/100). This URL exhibits ${findings.length} suspicious structural or lexical indicator(s). Verify the domain carefully before proceeding.`;
  } else {
    summary = `High heuristic risk (${riskScore}/100). Multiple strong phishing or obfuscation indicators (${findings.length} findings) were detected. Do not enter credentials or download files from this link.`;
  }

  const recommendations = buildRecommendations(classification, findings, isShortener, isHttps);

  return {
    originalUrl: trimmed,
    normalizedUrl: fullNormalized,
    parsedUrl: {
      protocol: parsed.protocol.replace(':', ''),
      hostname,
      registrableDomain: domainInfo.registrableDomain,
      subdomains: domainInfo.subdomains,
      subdomainCount: domainInfo.subdomainCount,
      tld: domainInfo.tld,
      port: parsed.port || '',
      path: parsed.pathname || '/',
      queryLength,
      urlLength,
      isIpAddress,
    },
    riskScore,
    rawScore,
    classification,
    findings,
    passedChecks,
    summary,
    recommendations,
    assessmentDisclaimer: {
      mode: 'heuristic',
      heuristicAssessment: true,
      threatIntelVerified: false,
      threatIntelStatus: 'Not Checked (Local Heuristic Mode)',
      fetchedRemoteUrl: false,
      notice:
        'This result is a static, rule-based heuristic risk assessment computed from URL structure and lexical patterns only. The target URL was never fetched, visited, or opened, and no live external threat-intelligence database was queried.',
    },
  };
}

function buildRecommendations(classification, findings, isShortener, isHttps) {
  const recs = [];
  const ruleIds = new Set(findings.map((f) => f.ruleId));

  if (classification === 'Dangerous') {
    recs.push('Avoid opening this URL or submitting passwords, payment details, or personal information.');
  } else if (classification === 'Suspicious') {
    recs.push('Treat this link with caution and independently verify the sender or destination before interacting.');
  } else {
    recs.push('Even when heuristic checks look clean, verify the sender context before entering sensitive credentials.');
  }

  if (ruleIds.has('BRAND_IMPERSONATION') || ruleIds.has('TYPOSQUAT_LEETSPEAK')) {
    recs.push('Navigate to the organization by typing its official domain directly or using a trusted bookmark.');
  }
  if (isShortener) {
    recs.push('Ask the sender for the full unshortened URL before clicking, since shortened destinations are masked.');
  }
  if (!isHttps) {
    recs.push('Never submit login credentials or payment information over an unencrypted http:// connection.');
  }
  if (ruleIds.has('EXECUTABLE_DOWNLOAD_PATH') || ruleIds.has('DOUBLE_FILE_EXTENSION')) {
    recs.push('Do not download or execute files from unverified links.');
  }

  return recs;
}

module.exports = {
  analyzeUrl,
  validateAndParseUrl,
  extractDomainStructure,
};
