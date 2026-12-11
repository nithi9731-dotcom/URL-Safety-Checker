const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { analyzeUrl } = require('../src/services/urlAnalyzer');

describe('URL Safety Checker - Heuristic Analyzer', () => {
  it('classifies a clean HTTPS domain URL as Safe with heuristic provenance', () => {
    const result = analyzeUrl('https://developer.mozilla.org/en-US/docs/Web/Security');
    assert.equal(result.classification, 'Safe');
    assert.ok(result.riskScore < 30);
    assert.equal(result.parsedUrl.protocol, 'https');
    assert.equal(result.parsedUrl.registrableDomain, 'mozilla.org');
    assert.equal(result.assessmentDisclaimer.heuristicAssessment, true);
    assert.equal(result.assessmentDisclaimer.threatIntelVerified, false);
    assert.equal(result.assessmentDisclaimer.fetchedRemoteUrl, false);
  });

  it('rejects empty, malformed, and dangerous non-http schemes', () => {
    assert.throws(() => analyzeUrl(''), /enter a URL/i);
    assert.throws(() => analyzeUrl('javascript:alert(1)'), /unsafe URL scheme/i);
    assert.throws(() => analyzeUrl('data:text/html,<script>alert(1)</script>'), /unsafe URL scheme/i);
    assert.throws(() => analyzeUrl('not-a-valid-url'), /must start with http/i);
  });

  it('detects missing HTTPS encryption', () => {
    const result = analyzeUrl('http://example.com/about');
    assert.ok(result.findings.some((f) => f.ruleId === 'NO_HTTPS'));
    assert.ok(result.riskScore >= 18);
  });

  it('detects raw IPv4 address-based URLs and compound login risk', () => {
    const result = analyzeUrl('http://192.168.10.25/account/login/verify');
    assert.ok(result.findings.some((f) => f.ruleId === 'IP_ADDRESS_HOST'));
    assert.ok(result.findings.some((f) => f.ruleId === 'COMPOUND_IP_LOGIN'));
    assert.equal(result.parsedUrl.isIpAddress, true);
    assert.equal(result.classification, 'Dangerous');
  });

  it('detects known URL shorteners without following redirects', () => {
    const result = analyzeUrl('https://bit.ly/3xTestLink');
    assert.ok(result.findings.some((f) => f.ruleId === 'URL_SHORTENER'));
  });

  it('detects suspicious TLDs, punycode, @ obfuscation, and typosquatting', () => {
    const puny = analyzeUrl('https://xn--pypal-4ve.xyz/signin');
    assert.ok(puny.findings.some((f) => f.ruleId === 'PUNYCODE_HOMOGRAPH'));
    assert.ok(puny.findings.some((f) => f.ruleId === 'SUSPICIOUS_TLD'));

    const atTrick = analyzeUrl('https://paypal.com@evil-host.top/login');
    assert.ok(atTrick.findings.some((f) => f.ruleId === 'AT_SYMBOL_OBFUSCATION'));
    assert.equal(atTrick.classification, 'Dangerous');

    const leet = analyzeUrl('https://paypa1-security.com/verify');
    assert.ok(leet.findings.some((f) => f.ruleId === 'TYPOSQUAT_LEETSPEAK'));
  });

  it('detects multiple/excessive subdomains and brand impersonation', () => {
    const result = analyzeUrl(
      'http://login.secure.paypal.com.verify-account.xyz/update?session=longquerystringvalue1234567890abcdefghijklmnopqrstuvwxyz1234567890abcdefghijklmnopqrstuvwxyz'
    );
    assert.ok(result.findings.some((f) => f.ruleId === 'EXCESSIVE_SUBDOMAINS'));
    assert.ok(result.findings.some((f) => f.ruleId === 'BRAND_IMPERSONATION'));
    assert.ok(result.findings.some((f) => f.ruleId === 'COMPOUND_BRAND_PHISHING'));
    assert.ok(result.findings.some((f) => f.ruleId === 'SEVERE_URL_LENGTH'));
    assert.equal(result.classification, 'Dangerous');
    assert.ok(result.riskScore <= 100);
  });
});
