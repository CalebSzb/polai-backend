const test = require('node:test');
const assert = require('node:assert/strict');
const {
  computePersonalizedScore,
  computeViolations,
  looksLikePolicy,
  extractBodyText,
  canonicalUrl,
  parseInput,
  keepOnlyRealQuotes,
  validateParsedAnalysis,
} = require('./index');
const { assertAllowedUrl, isPublicAddress } = require('./safeHttp');

function makeFacts(overrides = {}) {
  const base = {
    sellsOrSharesData: { present: false, severity: 'none', evidence: '' },
    tracksLocation: { present: false, severity: 'none', evidence: '' },
    usesDataForAiTraining: { present: false, severity: 'none', evidence: '' },
    readsClipboard: { present: false, severity: 'none', evidence: '' },
    collectsBiometrics: { present: false, severity: 'none', evidence: '' },
    usesAdIdentifiers: { present: false, severity: 'none', evidence: '' },
    syncsContacts: { present: false, severity: 'none', evidence: '' },
    retainsDataIndefinitely: { present: false, severity: 'none', evidence: '' },
  };
  return { ...base, ...overrides };
}

test('computePersonalizedScore returns 100 when no boundaries are enabled', () => {
  const facts = makeFacts({
    sellsOrSharesData: { present: true, severity: 'high', evidence: 'We sell data.' },
    collectsBiometrics: { present: true, severity: 'high', evidence: 'We collect faceprints.' },
  });
  const allOff = {
    blockDataSharing: false,
    blockLocationTracking: false,
    blockAiTraining: false,
    blockClipboardAccess: false,
    blockBiometrics: false,
    blockAdIdentifiers: false,
    blockContactSync: false,
    blockIndefiniteRetention: false,
  };
  assert.equal(computePersonalizedScore(facts, allOff), 100);
});

test('computePersonalizedScore is monotonic and weighted by severity', () => {
  const facts = makeFacts({
    sellsOrSharesData: { present: true, severity: 'high', evidence: '' },
    tracksLocation: { present: true, severity: 'low', evidence: '' },
  });
  const onlyLocation = { blockLocationTracking: true };
  const both = { blockLocationTracking: true, blockDataSharing: true };

  const locScore = computePersonalizedScore(facts, onlyLocation);
  const bothScore = computePersonalizedScore(facts, both);
  assert.ok(locScore < 100);
  assert.ok(bothScore < locScore);
});

test('computeViolations emits backward-compatible string array for enabled facts', () => {
  const facts = makeFacts({
    sellsOrSharesData: { present: true, severity: 'high', evidence: 'We sell data.' },
    readsClipboard: { present: true, severity: 'medium', evidence: 'We read clipboard.' },
  });
  const violations = computeViolations(facts, {
    blockDataSharing: true,
    blockClipboardAccess: false,
  });
  assert.equal(violations.length, 1);
  assert.match(violations[0], /Shares or sells your data.*severity: high/);
});

test('extractBodyText preserves spacing across block and list tags and strips scripts', () => {
  const html = `
    <html><body>
      <script>alert("secret")</script>
      <nav>Home About</nav>
      <h1>Privacy Policy</h1>
      <p>We collect:</p>
      <ul><li>Email address</li><li>Device identifiers</li></ul>
    </body></html>
  `;
  const text = extractBodyText(html);
  assert.equal(text.includes('alert'), false);
  assert.equal(text.includes('Home About'), false);
  assert.equal(text, 'Privacy Policy We collect: Email address Device identifiers');
});

test('looksLikePolicy accepts concise policies and rejects short homepages', () => {
  const valid = 'Privacy Policy. ' + 'We collect personal information when you use our app. '.repeat(20);
  assert.equal(looksLikePolicy(valid), true);
  assert.equal(looksLikePolicy('Welcome to our app privacy page.'), false);
});

test('parseInput handles app names, bare domains, App Store, Play Store, and blocks SSRF', () => {
  assert.deepEqual(parseInput('TikTok'), { alias: 'name:tiktok', name: 'TikTok' });

  const bare = parseInput('Example.com/Privacy');
  assert.equal(bare.alias, 'url:example.com/Privacy');
  assert.equal(bare.url, 'https://Example.com/Privacy');

  const appStore = parseInput('https://apps.apple.com/us/app/spotify/id324684580?uo=4');
  assert.equal(appStore.alias, 'appstore:324684580');

  const playStore = parseInput('https://play.google.com/store/apps/details?id=com.spotify.music&hl=en');
  assert.equal(playStore.alias, 'playstore:com.spotify.music');

  assert.throws(() => parseInput('http://127.0.0.1/privacy'), /not allowed/i);
  assert.throws(() => parseInput('http://169.254.169.254/latest/meta-data'), /not allowed/i);
  assert.throws(() => parseInput('https://internal.local/privacy'), /not allowed/i);
});

test('canonicalUrl strips www, trailing slash, and tracking params', () => {
  assert.equal(
    canonicalUrl('https://www.example.com/privacy/?utm_source=x&uo=4&lang=en'),
    'example.com/privacy?lang=en'
  );
});

test('safeHttp validates public IPs and rejects unsafe URLs', () => {
  assert.equal(isPublicAddress('8.8.8.8'), true);
  assert.equal(isPublicAddress('10.0.0.1'), false);
  assert.equal(isPublicAddress('192.168.1.1'), false);
  assert.equal(isPublicAddress('::1'), false);

  assert.throws(() => assertAllowedUrl('ftp://example.com/privacy'), /not allowed/i);
  assert.throws(() => assertAllowedUrl('https://example.com:8443/privacy'), /not allowed/i);
  assert.throws(() => assertAllowedUrl('https://user:pass@example.com/privacy'), /not allowed/i);
});

test('keepOnlyRealQuotes preserves real evidence and clears hallucinated quotes', () => {
  const policyText = 'Effective Date: January 1, 2026. We may share your personal data with advertising partners.';
  const analysis = {
    appName: 'DemoApp',
    effectiveDate: 'January 1, 2026',
    summary: 'Summary text.',
    facts: makeFacts({
      sellsOrSharesData: {
        present: true,
        severity: 'high',
        evidence: 'We may share your personal data with advertising partners.',
      },
      tracksLocation: {
        present: true,
        severity: 'medium',
        evidence: 'We constantly track your GPS coordinates everywhere.',
      },
    }),
    rawRedFlags: ['Shares data with ad partners'],
  };

  assert.equal(validateParsedAnalysis(analysis), true);
  const cleaned = keepOnlyRealQuotes(analysis, policyText);
  assert.equal(cleaned.effectiveDate, 'January 1, 2026');
  assert.equal(
    cleaned.facts.sellsOrSharesData.evidence,
    'We may share your personal data with advertising partners.'
  );
  assert.equal(cleaned.facts.tracksLocation.evidence, '');
});
