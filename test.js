const test = require('node:test');
const assert = require('node:assert/strict');
const {
  ANALYSIS_SCHEMA_VERSION,
  computePersonalizedScore,
  computeViolations,
  looksLikePolicy,
  extractBodyText,
  canonicalUrl,
  parseInput,
  keepOnlyRealQuotes,
  validateParsedAnalysis,
  buildAuditUpdate,
  createAuditService,
  createAiAnalyzer,
  parseGeminiModels,
  getConfiguredFallbackProviders,
  parseAnalysisJson,
  formatAuditResponse,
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

test('buildAuditUpdate omits empty $set on alias-only updates and deduplicates aliases', () => {
  const aliasOnly = buildAuditUpdate(null, ['name:demo', 'appstore:1', 'name:demo', '']);
  assert.equal(aliasOnly.hasFields, false);
  assert.deepEqual(aliasOnly.update, {
    $addToSet: { aliases: { $each: ['name:demo', 'appstore:1'] } },
  });

  const withFields = buildAuditUpdate({ checkedAt: new Date('2026-01-01T00:00:00Z') }, ['name:demo']);
  assert.equal(withFields.hasFields, true);
  assert.ok(withFields.update.$set);
  assert.deepEqual(withFields.update.$addToSet, { aliases: { $each: ['name:demo'] } });
});

function createMemoryStore(initialDocs = []) {
  const docs = new Map(initialDocs.map((d) => [d.policyKey, structuredClone(d)]));

  return {
    docs,
    async findAudit(filter) {
      for (const doc of docs.values()) {
        if (filter.aliases && doc.aliases?.includes(filter.aliases)) return structuredClone(doc);
        if (filter.policyKey?.$in && filter.policyKey.$in.includes(doc.policyKey)) return structuredClone(doc);
        if (typeof filter.policyKey === 'string' && doc.policyKey === filter.policyKey) return structuredClone(doc);
      }
      return null;
    },
    async saveAudit(policyKey, fields, aliases) {
      const { update, hasFields } = buildAuditUpdate(fields, aliases);
      assert.equal('$set' in update && Object.keys(update.$set).length === 0, false);
      const existing = docs.get(policyKey);
      if (!existing && !hasFields) return;
      const next = existing ? structuredClone(existing) : { policyKey, aliases: [] };
      if (hasFields) Object.assign(next, structuredClone(update.$set));
      if (update.$addToSet?.aliases?.$each) {
        next.aliases = [...new Set([...(next.aliases || []), ...update.$addToSet.aliases.$each])];
      }
      docs.set(policyKey, next);
    },
  };
}

test('stores scraped clauses once and reapplies each user settings without re-fetching or calling AI', async () => {
  const store = createMemoryStore();
  let scrapeCalls = 0;
  let aiCalls = 0;

  const service = createAuditService({
    findAudit: store.findAudit,
    saveAudit: store.saveAudit,
    findStoreUrl: async () => 'https://apps.apple.com/us/app/demo/id999?uo=4',
    resolvePolicyUrls: async (u) => (u.includes('apps.apple.com') ? ['https://demo.example.com/privacy'] : [u]),
    scrapePolicyText: async () => {
      scrapeCalls += 1;
      return { text: 'Demo Privacy Policy text v1', finalUrl: 'https://demo.example.com/privacy' };
    },
    analyzeWithGemini: async () => {
      aiCalls += 1;
      return {
        appName: 'Demo',
        effectiveDate: 'Jan 1, 2026',
        summary: 'Collects location and clipboard.',
        facts: makeFacts({
          tracksLocation: { present: true, severity: 'high', evidence: 'Tracks GPS.' },
          readsClipboard: { present: true, severity: 'medium', evidence: 'Reads clipboard.' },
        }),
        rawRedFlags: ['Tracks GPS', 'Reads clipboard'],
      };
    },
    now: () => new Date('2026-12-01T00:00:00Z'),
  });

  // First user scans by App Store link with clipboard blocked
  const first = await service.getAudit('https://apps.apple.com/us/app/demo/id999?uo=4');
  assert.equal(first.source, 'live');
  assert.equal(scrapeCalls, 1);
  assert.equal(aiCalls, 1);

  const userAResponse = formatAuditResponse(first.audit, first.source, {
    blockLocationTracking: true,
    blockClipboardAccess: true,
  });
  assert.equal(userAResponse.data.violations.length, 2);

  // Second user searches by app name with different preferences: no scrape, no AI
  const second = await service.getAudit('Demo');
  assert.equal(second.source, 'cache');
  assert.equal(scrapeCalls, 1);
  assert.equal(aiCalls, 1);

  const userBResponse = formatAuditResponse(second.audit, second.source, {
    blockLocationTracking: true,
    blockClipboardAccess: false,
  });
  assert.equal(userBResponse.data.violations.length, 1);
  assert.ok(userBResponse.data.privacyScore > userAResponse.data.privacyScore);

  // Third scan by app name hits Step 1 directly with alias saved
  const savedDoc = store.docs.get('demo.example.com/privacy');
  assert.ok(savedDoc.aliases.includes('name:demo'));
  assert.ok(savedDoc.aliases.includes('appstore:999'));
  assert.ok(savedDoc.aliases.includes('url:demo.example.com/privacy'));
});

test('stale refresh with unchanged textHash reuses clauses without calling AI even across URL redirects', async () => {
  const crypto = require('crypto');
  const policyText = 'Unchanged Demo Privacy Policy text';
  const textHash = crypto.createHash('sha256').update(policyText).digest('hex');

  const store = createMemoryStore([
    {
      policyKey: 'old.example.com/privacy',
      aliases: ['name:demo'],
      sourceUrl: 'https://old.example.com/privacy',
      textHash,
      schemaVersion: ANALYSIS_SCHEMA_VERSION,
      analyzedAt: new Date('2026-01-01T00:00:00Z'),
      checkedAt: new Date('2026-01-01T00:00:00Z'),
      analysis: {
        appName: 'Demo',
        effectiveDate: '',
        summary: 'Stored summary',
        facts: makeFacts({ sellsOrSharesData: { present: true, severity: 'high', evidence: 'Sells data.' } }),
        rawRedFlags: ['Sells data'],
      },
    },
  ]);

  let aiCalls = 0;
  const service = createAuditService({
    findAudit: store.findAudit,
    saveAudit: store.saveAudit,
    findStoreUrl: async () => 'https://apps.apple.com/us/app/demo/id555',
    resolvePolicyUrls: async () => ['https://old.example.com/privacy'],
    scrapePolicyText: async () => ({
      text: policyText,
      finalUrl: 'https://new.example.com/privacy',
    }),
    analyzeWithGemini: async () => {
      aiCalls += 1;
      throw new Error('Should not invoke AI when textHash is unchanged');
    },
    now: () => new Date('2026-12-01T00:00:00Z'),
  });

  const refreshed = await service.getAudit('Demo');
  assert.equal(refreshed.source, 'cache');
  assert.equal(aiCalls, 0);
  const carried = store.docs.get('new.example.com/privacy');
  assert.ok(carried.analysis);
  assert.equal(carried.schemaVersion, ANALYSIS_SCHEMA_VERSION);
  assert.equal(carried.sourceUrl, 'https://new.example.com/privacy');
});

test('stale alias record does not mask a fresh audit stored under store alias', async () => {
  const freshAnalysis = {
    appName: 'Demo',
    effectiveDate: '',
    summary: 'Fresh summary',
    facts: makeFacts(),
    rawRedFlags: [],
  };
  const store = createMemoryStore([
    {
      policyKey: 'stale.example.com/privacy',
      aliases: ['name:demo'],
      textHash: 'old',
      schemaVersion: ANALYSIS_SCHEMA_VERSION - 1,
      checkedAt: new Date('2026-01-01T00:00:00Z'),
      analysis: freshAnalysis,
    },
    {
      policyKey: 'fresh.example.com/privacy',
      aliases: ['appstore:777'],
      textHash: 'new',
      schemaVersion: ANALYSIS_SCHEMA_VERSION,
      analyzedAt: new Date('2026-11-28T00:00:00Z'),
      checkedAt: new Date('2026-11-28T00:00:00Z'),
      analysis: freshAnalysis,
    },
  ]);

  let scrapeCalls = 0;
  const service = createAuditService({
    findAudit: store.findAudit,
    saveAudit: store.saveAudit,
    findStoreUrl: async () => 'https://apps.apple.com/us/app/demo/id777',
    resolvePolicyUrls: async () => {
      throw new Error('Should hit fresh store alias cache before resolving URLs');
    },
    scrapePolicyText: async () => {
      scrapeCalls += 1;
      throw new Error('Should not scrape');
    },
    analyzeWithGemini: async () => {
      throw new Error('Should not call AI');
    },
    now: () => new Date('2026-12-01T00:00:00Z'),
  });

  const res = await service.getAudit('Demo');
  assert.equal(res.source, 'cache');
  assert.equal(scrapeCalls, 0);
  assert.equal(res.audit.policyKey, 'fresh.example.com/privacy');
  assert.ok(store.docs.get('fresh.example.com/privacy').aliases.includes('name:demo'));
});

test('parseGeminiModels returns defaults or deduplicated GEMINI_MODELS list', () => {
  const defaults = parseGeminiModels({});
  assert.ok(defaults.length >= 2);
  assert.equal(defaults[0], 'gemini-3.5-flash-lite');

  const custom = parseGeminiModels({ GEMINI_MODELS: ' gemini-a , gemini-b, gemini-a , ' });
  assert.deepEqual(custom, ['gemini-a', 'gemini-b']);
});

test('getConfiguredFallbackProviders detects free-tier and custom OpenAI-compatible env vars', () => {
  assert.deepEqual(getConfiguredFallbackProviders({}), []);

  const configured = getConfiguredFallbackProviders({
    GROQ_API_KEY: 'gsk_test',
    CEREBRAS_API_KEY: 'csk_test',
    OPENROUTER_API_KEY: 'ork_test',
    FALLBACK_AI_API_KEY: 'sk_test',
    FALLBACK_AI_BASE_URL: 'https://custom.example.com/v1/',
    FALLBACK_AI_MODEL: 'custom-model',
    FALLBACK_AI_NAME: 'custom',
  });

  assert.deepEqual(
    configured.map((p) => p.name),
    ['custom', 'groq', 'cerebras', 'openrouter']
  );
  assert.equal(configured[0].baseUrl, 'https://custom.example.com/v1');
  assert.equal(configured[1].baseUrl, 'https://api.groq.com/openai/v1');
});

test('parseAnalysisJson strips markdown fences and normalizes severity casing', () => {
  const raw = '```json\n' + JSON.stringify({
    appName: 'Demo',
    effectiveDate: '2026-01-01',
    summary: 'Summary',
    facts: makeFacts({
      sellsOrSharesData: { present: true, severity: 'HIGH', evidence: 'We sell data.' },
    }),
    rawRedFlags: ['Sells data', ''],
  }) + '\n```';

  const parsed = parseAnalysisJson(raw);
  assert.equal(parsed.facts.sellsOrSharesData.severity, 'high');
  assert.deepEqual(parsed.rawRedFlags, ['Sells data']);

  assert.throws(() => parseAnalysisJson('not json'), /malformed/i);
});

test('createAiAnalyzer cascades across Gemini models on 503/429 and verifies quotes', async () => {
  const calls = [];
  const policyText = 'We share personal data with partners. Effective Date: May 1, 2026.';

  const analyze = createAiAnalyzer({
    getGeminiApiKey: () => 'gem-key',
    getGeminiModels: () => ['gemini-primary', 'gemini-secondary'],
    getFallbackProviders: () => [],
    callGeminiModel: async ({ modelName }) => {
      calls.push(modelName);
      if (modelName === 'gemini-primary') {
        const err = new Error('503 Service Unavailable: high demand');
        err.status = 503;
        throw err;
      }
      return {
        appName: 'Demo',
        effectiveDate: 'May 1, 2026',
        summary: 'Shares data.',
        facts: makeFacts({
          sellsOrSharesData: {
            present: true,
            severity: 'high',
            evidence: 'We share personal data with partners.',
          },
          tracksLocation: {
            present: true,
            severity: 'low',
            evidence: 'Hallucinated quote not in policy.',
          },
        }),
        rawRedFlags: ['Shares data'],
      };
    },
  });

  const result = await analyze(policyText);
  assert.deepEqual(calls, ['gemini-primary', 'gemini-secondary']);
  assert.equal(result.facts.sellsOrSharesData.evidence, 'We share personal data with partners.');
  assert.equal(result.facts.tracksLocation.evidence, '');
});

test('createAiAnalyzer skips remaining Gemini models on auth error and uses secondary provider', async () => {
  const calls = [];
  const policyText = 'We track GPS location.';

  const analyze = createAiAnalyzer({
    getGeminiApiKey: () => 'bad-key',
    getGeminiModels: () => ['gemini-1', 'gemini-2'],
    getFallbackProviders: () => [
      { id: 'openai-compat:groq:llama', name: 'groq', apiKey: 'gsk', baseUrl: 'https://api.groq.com/openai/v1', model: 'llama' },
    ],
    callGeminiModel: async ({ modelName }) => {
      calls.push(`gemini:${modelName}`);
      const err = new Error('API key invalid');
      err.status = 403;
      throw err;
    },
    callOpenAiCompatibleProvider: async ({ provider }) => {
      calls.push(provider.name);
      return {
        appName: 'Demo',
        effectiveDate: '',
        summary: 'Tracks location.',
        facts: makeFacts({
          tracksLocation: { present: true, severity: 'medium', evidence: 'We track GPS location.' },
        }),
        rawRedFlags: ['Tracks location'],
      };
    },
  });

  const result = await analyze(policyText);
  assert.deepEqual(calls, ['gemini:gemini-1', 'groq']);
  assert.equal(result.facts.tracksLocation.present, true);
});

test('createAiAnalyzer puts overloaded models in temporary cooldown and recovers after cooldownMs', async () => {
  let now = 1000;
  let primaryDown = true;
  const calls = [];

  const analyze = createAiAnalyzer({
    getGeminiApiKey: () => 'gem-key',
    getGeminiModels: () => ['gemini-primary', 'gemini-backup'],
    getFallbackProviders: () => [],
    cooldownMs: 60000,
    nowMs: () => now,
    callGeminiModel: async ({ modelName }) => {
      calls.push(modelName);
      if (modelName === 'gemini-primary' && primaryDown) {
        const err = new Error('429 Too Many Requests');
        err.status = 429;
        throw err;
      }
      return {
        appName: 'Demo',
        effectiveDate: '',
        summary: 'OK',
        facts: makeFacts(),
        rawRedFlags: [],
      };
    },
  });

  // First call: primary fails -> falls back to backup and puts primary on cooldown
  await analyze('Policy text');
  assert.deepEqual(calls, ['gemini-primary', 'gemini-backup']);

  // Second call within cooldown: goes straight to healthy backup
  calls.length = 0;
  now += 10000;
  await analyze('Policy text');
  assert.deepEqual(calls, ['gemini-backup']);

  // After cooldown expires and primary recovers: primary is tried first again
  calls.length = 0;
  primaryDown = false;
  now += 60000;
  await analyze('Policy text');
  assert.deepEqual(calls, ['gemini-primary']);
});

test('createAiAnalyzer returns graceful 503 HttpError when all providers fail or budget expires', async () => {
  let now = 0;
  const analyze = createAiAnalyzer({
    getGeminiApiKey: () => 'gem-key',
    getGeminiModels: () => ['gemini-1', 'gemini-2'],
    getFallbackProviders: () => [],
    totalTimeoutMs: 1000,
    nowMs: () => now,
    callGeminiModel: async () => {
      now += 600; // consumes budget after first attempt
      const err = new Error('503 Service Unavailable');
      err.status = 503;
      throw err;
    },
  });

  await assert.rejects(
    () => analyze('Policy text'),
    (err) => err.statusCode === 503 && /high demand/i.test(err.message)
  );

  const unconfigured = createAiAnalyzer({
    getGeminiApiKey: () => '',
    getFallbackProviders: () => [],
  });
  await assert.rejects(
    () => unconfigured('Policy text'),
    (err) => err.statusCode === 503 && /not configured/i.test(err.message)
  );
});
