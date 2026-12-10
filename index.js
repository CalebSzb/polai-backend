require('dotenv').config();
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const cheerio = require('cheerio');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');
const crypto = require('crypto');
const { safeGet, assertAllowedUrl } = require('./safeHttp');
const { GoogleGenerativeAI } = require('@google/generative-ai');

const app = express();
const PORT = process.env.PORT || 10000;

// 1. Enable trust proxy BEFORE rate limiters or middleware
app.set('trust proxy', 1);

// 2. Middleware & Rate Limiting
app.use(cors());
app.use(express.json());

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // Limit each IP to 100 requests per window
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(limiter);

// 3. MongoDB Setup
// The database is only a cache: if it is unreachable, scans still run.
mongoose.set('bufferCommands', false); // fail fast instead of hanging 10s
const dbReady = () => mongoose.connection.readyState === 1;
const MONGODB_URI = process.env.MONGODB_URI;

function connectDb() {
  if (!MONGODB_URI) {
    console.error('❌ MongoDB Connection Error: MONGODB_URI environment variable is missing!');
    return;
  }
  mongoose
    .connect(MONGODB_URI)
    .then(() => console.log('✅ Connected to MongoDB Atlas Cloud Database'))
    .catch((err) => console.error('❌ MongoDB Connection Error:', err.message));
}

class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

let gplayPromise;
function getGplay() {
  if (!gplayPromise) {
    gplayPromise = import('google-play-scraper').then((m) => m.default || m);
  }
  return gplayPromise;
}

// Bump this whenever the shape of `analysis` changes. Older records are re-analysed.
const ANALYSIS_SCHEMA_VERSION = 4; // v4: evidence sentences and effective date

// How long a stored audit is served without even re-downloading the policy.
// After that the page is re-read, and the AI only runs if its text changed.
const REFRESH_AFTER_MS = (Number(process.env.REFRESH_DAYS) || 30) * 24 * 60 * 60 * 1000;

// One record per privacy policy, kept permanently. It holds the extracted facts
// and clauses only: each user's settings are applied when it is read.
// `aliases` are the inputs that lead to it (app name, App Store id, URL).
const AuditSchema = new mongoose.Schema({
  policyKey: { type: String, required: true, unique: true },
  aliases: { type: [String], index: true },
  sourceUrl: String,
  textHash: String,
  analysis: Object, // { appName, effectiveDate, summary, facts, rawRedFlags }
  schemaVersion: Number,
  analyzedAt: Date,
  checkedAt: Date,
});

const Audit = mongoose.models.Audit || mongoose.model('Audit', AuditSchema);

// 4. Initialize Gemini AI Client
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY || '');

// 5. Fact keys, severity scale, and preference mapping
// -----------------------------------------------------
// Architecture: Gemini's ONLY job is extraction — for each fact, does the
// policy do this (true/false) and how severe is it in context (none/low/
// medium/high)? All scoring math is deterministic code below, not model
// output. This keeps the score reproducible, auditable, and immediately
// responsive to preference changes without re-calling the AI.

const FACT_KEYS = [
  'sellsOrSharesData',
  'tracksLocation',
  'usesDataForAiTraining',
  'readsClipboard',
  'collectsBiometrics',
  'usesAdIdentifiers',
  'syncsContacts',
  'retainsDataIndefinitely',
];

const SEVERITY_LEVELS = ['none', 'low', 'medium', 'high'];

// Relative importance of each fact CATEGORY, independent of severity —
// selling data and biometric collection matter more than ad identifiers.
// These are proportions, not a scale that has to sum to 100.
const FACT_WEIGHTS = {
  sellsOrSharesData: 3,
  tracksLocation: 2,
  usesDataForAiTraining: 2,
  readsClipboard: 2,
  collectsBiometrics: 3,
  usesAdIdentifiers: 1,
  syncsContacts: 2,
  retainsDataIndefinitely: 2,
};
const TOTAL_FACT_WEIGHT = Object.values(FACT_WEIGHTS).reduce((sum, w) => sum + w, 0); // 17

// How much of a fact's weight actually applies, based on Gemini's
// contextual severity judgment for that fact.
const SEVERITY_MULTIPLIERS = {
  none: 0,
  low: 0.33,
  medium: 0.66,
  high: 1,
};

// Keys here must match UserPreferences (settings.tsx) on the left and a
// FACT_KEYS entry on the right.
const PREFERENCE_TO_FACT = {
  blockDataSharing: { factKey: 'sellsOrSharesData', message: 'Shares or sells your data with third parties.' },
  blockLocationTracking: { factKey: 'tracksLocation', message: 'Tracks your approximate or precise location.' },
  blockAiTraining: { factKey: 'usesDataForAiTraining', message: 'Uses your content to train AI models.' },
  blockClipboardAccess: { factKey: 'readsClipboard', message: 'Reads clipboard or device sensor data.' },
  blockBiometrics: { factKey: 'collectsBiometrics', message: 'Collects biometric identifiers (face, voice, etc).' },
  blockAdIdentifiers: { factKey: 'usesAdIdentifiers', message: 'Uses ad identifiers (IDFA/AAID) for tracking.' },
  blockContactSync: { factKey: 'syncsContacts', message: 'Syncs or uploads your contact list.' },
  blockIndefiniteRetention: { factKey: 'retainsDataIndefinitely', message: 'Retains your data indefinitely.' },
};

// Mirrors defaultPreferences in settings.tsx, used when a client sends none.
const DEFAULT_PREFERENCES = {
  blockDataSharing: true,
  blockLocationTracking: true,
  blockAiTraining: true,
  blockClipboardAccess: false,
  blockBiometrics: true,
  blockAdIdentifiers: true,
  blockContactSync: false,
  blockIndefiniteRetention: true,
};

// 6. Deterministic scoring — no AI involved past fact extraction.
//
// ONE formula, not two stacked ones. A boundary the user has OFF means "I
// don't care about this" -> that fact contributes nothing to the score,
// regardless of how severe it is. A boundary they have ON means "I care
// about this" -> its weighted severity counts toward the deduction.
//
// This replaces an earlier version that computed an "objective" severity
// score and then separately subtracted more points per active violation —
// which double-counted the same facts twice and collapsed almost any large
// app's score to 0 once more than a few boundaries were toggled on. Caring
// about nothing now correctly yields 100 (nothing you asked to be protected
// from is being violated); caring about everything yields the full
// severity-weighted score for the app, which can legitimately still be low
// for a heavy offender, but only counted once.
//
// Normalizing by the FIXED total weight (not just the active subset) keeps
// the scale consistent and monotonic: caring about fewer things can only
// ever raise your score, never lower it, and a given app's "care about
// everything" score is always the same number regardless of how you got
// there.
function normalizePreferences(preferences) {
  return preferences &&
    typeof preferences === 'object' &&
    !Array.isArray(preferences) &&
    Object.keys(preferences).length > 0
    ? preferences
    : DEFAULT_PREFERENCES;
}

function computePersonalizedScore(facts, preferences) {
  const activePrefs = normalizePreferences(preferences);
  let weightedDeduction = 0;

  for (const [prefKey, { factKey }] of Object.entries(PREFERENCE_TO_FACT)) {
    if (activePrefs[prefKey] !== true) continue; // user doesn't care about this boundary -> ignore it
    const entry = facts?.[factKey];
    const severity = entry?.present === false ? 'none' : (entry?.severity || 'none');
    const multiplier = SEVERITY_MULTIPLIERS[severity] ?? 0;
    weightedDeduction += (FACT_WEIGHTS[factKey] || 0) * multiplier;
  }

  const score = 100 * (1 - weightedDeduction / TOTAL_FACT_WEIGHT);
  return Math.max(0, Math.min(100, Math.round(score)));
}

function computeViolations(facts, preferences) {
  if (!facts) return [];
  const activePrefs = normalizePreferences(preferences);
  const violations = [];

  for (const [prefKey, { factKey, message }] of Object.entries(PREFERENCE_TO_FACT)) {
    const entry = facts[factKey];
    if (activePrefs[prefKey] === true && entry?.present === true) {
      const severity = entry.severity || 'unknown';
      violations.push(`${message} (severity: ${severity})`);
    }
  }
  return violations;
}


// 7. Helpers: turn the user's input into the developer's privacy policy text
const MAX_POLICY_CHARS = 150000; // long policies were being cut off at 30,000
const USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
  'PolAI/1.0', // some sites (e.g. Instagram) only send readable HTML to non-browsers
];

function requestHeaders(userAgent) {
  return {
    'User-Agent': userAgent,
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
  };
}

// Guards against analysing a homepage, store listing or error page by mistake.
function looksLikePolicy(text) {
  return (
    text.length >= 800 &&
    /privacy/i.test(text) &&
    /personal (data|information)|information (we|that we) collect|we collect|data we process|how we use your|data controller/i.test(text)
  );
}

// Extracts readable body text without merging words across HTML block/list tags.
function extractBodyText(html) {
  const $ = cheerio.load(html);
  $('script, style, nav, footer, header, iframe, noscript, svg').remove();
  $('br').replaceWith(' ');
  $('p, div, li, h1, h2, h3, h4, h5, h6, tr, td, th, dt, dd, section, article, blockquote').append(' ');
  return $('body').text().replace(/\s+/g, ' ').trim();
}

// Returns the page's policy text, or null if it can't be read.
async function fetchPolicyPage(url, userAgent, redirectsLeft = 2) {
  const response = await safeGet(url, { headers: requestHeaders(userAgent) });
  const contentType = String(response.headers?.['content-type'] || '').toLowerCase();
  if (contentType.includes('application/pdf')) {
    throw new HttpError(422, 'This privacy policy is a PDF document, which cannot be scanned yet.');
  }

  const resolvedUrl = response.request?.res?.responseUrl || url;
  const data = response.data;
  const text = extractBodyText(data);
  if (looksLikePolicy(text)) {
    return { text: text.slice(0, MAX_POLICY_CHARS), finalUrl: resolvedUrl };
  }

  // Some pages (e.g. Google's) redirect with a <meta refresh> tag instead of HTTP.
  const refresh = String(data).match(/<meta[^>]*URL=([^"'>\s]+)[^>]*http-equiv=["']?refresh/i)
    || String(data).match(/<meta[^>]*http-equiv=["']?refresh[^>]*URL=([^"'>\s]+)/i);
  if (refresh && redirectsLeft > 0) {
    return fetchPolicyPage(new URL(refresh[1], resolvedUrl).href, userAgent, redirectsLeft - 1);
  }
  return null;
}

// App Store listing -> the developer's own privacy policy link (with Play Store fallback).
async function findDeveloperPolicyUrl(storeUrl) {
  const { data } = await safeGet(storeUrl, { headers: requestHeaders(USER_AGENTS[0]) });
  const $ = cheerio.load(data);
  const links = $('a[href^="http"]').toArray().map((el) => ({ href: $(el).attr('href'), label: $(el).text() }));
  // Prefer the link Apple labels as the developer's; otherwise any non-Apple privacy link.
  const match =
    links.find((l) => /developer.s privacy policy/i.test(l.label)) ||
    links.find((l) => /privacy/i.test(l.href) && !/\/\/([^/]*\.)?apple\.com\//i.test(l.href));
  if (match) return match.href;

  // Fallback: try looking up the app on Google Play if the App Store HTML lacks a link.
  const titleSlug = new URL(storeUrl).pathname.match(/\/app\/([^/]+)\//)?.[1]?.replace(/-/g, ' ');
  if (titleSlug) {
    try {
      const gplay = await getGplay();
      const hits = await gplay.search({ term: titleSlug, num: 1 });
      if (hits?.[0]?.appId) {
        const details = await gplay.app({ appId: hits[0].appId });
        if (details?.privacyPolicy) return details.privacyPolicy;
      }
    } catch (err) {
      console.warn(`Play Store fallback failed for ${titleSlug}: ${err.message}`);
    }
  }
  throw new HttpError(404, 'This App Store listing has no developer privacy policy link.');
}

// Play Store listing -> developer's privacy policy link.
async function findPlayStorePolicyUrl(storeUrl) {
  const appId = new URL(storeUrl).searchParams.get('id');
  if (!appId) {
    throw new HttpError(400, 'Invalid Google Play Store app link.');
  }
  try {
    const gplay = await getGplay();
    const details = await gplay.app({ appId });
    if (!details?.privacyPolicy) {
      throw new HttpError(404, 'This Play Store listing has no developer privacy policy link.');
    }
    return details.privacyPolicy;
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(404, `Could not load Google Play Store listing for "${appId}".`);
  }
}

// A stable form of a URL: no scheme, "www.", tracking parameters or trailing slash.
function canonicalUrl(raw) {
  const url = new URL(raw);
  [...url.searchParams.keys()]
    .filter((k) => k === 'uo' || k.startsWith('utm_'))
    .forEach((k) => url.searchParams.delete(k));
  const host = url.hostname.replace(/^www\./, '');
  return `${host}${url.pathname.replace(/\/+$/, '')}${url.search}`;
}

// What the user typed -> { alias, url } or { alias, name }.
function parseInput(rawQuery) {
  const input = rawQuery.trim();
  const isUrl = /^https?:\/\//i.test(input);
  if (!isUrl && (/\s/.test(input) || !input.includes('.'))) {
    return { alias: `name:${input.toLowerCase().replace(/\s+/g, ' ')}`, name: input };
  }
  const url = isUrl ? input : `https://${input}`; // keep the case: paths can be case-sensitive
  assertAllowedUrl(url);
  const parsed = new URL(url);
  const appId = parsed.hostname === 'apps.apple.com' && url.match(/\/id(\d+)/);
  if (appId) return { alias: `appstore:${appId[1]}`, url };
  const playId = parsed.hostname === 'play.google.com' && parsed.searchParams.get('id');
  if (playId) return { alias: `playstore:${playId}`, url };
  return { alias: `url:${canonicalUrl(url)}`, url };
}

// A plain app name: look it up on iTunes first, falling back to Google Play.
async function findStoreUrl(name) {
  try {
    const { data } = await axios.get('https://itunes.apple.com/search', {
      params: { term: name, entity: 'software', limit: 1 },
      timeout: 5000,
    });
    if (data.results?.length) return data.results[0].trackViewUrl;
  } catch (err) {
    console.warn(`iTunes lookup failed for "${name}": ${err.message}`);
  }

  try {
    const gplay = await getGplay();
    const hits = await gplay.search({ term: name, num: 1 });
    if (hits?.length && hits[0].url) return hits[0].url;
  } catch (err) {
    console.warn(`Google Play lookup failed for "${name}": ${err.message}`);
  }

  throw new HttpError(404, `No app found called "${name}".`);
}

// Inspects a homepage for explicit privacy policy links when common paths fail.
async function findPrivacyLinksOnPage(url) {
  try {
    const { data } = await safeGet(url, { headers: requestHeaders(USER_AGENTS[0]) });
    const $ = cheerio.load(data);
    const links = $('a[href]')
      .toArray()
      .map((el) => {
        const href = $(el).attr('href');
        const label = $(el).text().trim();
        try {
          const abs = new URL(href, url).href;
          return { href: abs, label };
        } catch {
          return null;
        }
      })
      .filter(Boolean);

    const exact = links.filter(
      (l) => /^https?:/i.test(l.href) && (/privacy/i.test(l.label) || /privacy/i.test(l.href))
    );
    return [...new Set(exact.map((l) => l.href))].slice(0, 3);
  } catch {
    return [];
  }
}

// The page(s) that may hold the policy for a URL.
async function resolvePolicyUrls(url) {
  const { hostname, pathname, origin } = new URL(url);
  if (hostname === 'apps.apple.com') return [await findDeveloperPolicyUrl(url)];
  if (hostname === 'play.google.com') return [await findPlayStorePolicyUrl(url)];

  // A bare domain is a homepage, so try common privacy policy paths first.
  if (pathname === '/') {
    return [
      `${origin}/privacy`,
      `${origin}/privacy-policy`,
      `${origin}/legal/privacy`,
      `${origin}/legal/privacy-policy`,
      url,
    ];
  }
  return [url];
}

// 8. Web Scraper Function
async function scrapePolicyText(urls) {
  let lastError = null;
  const tried = new Set();

  const tryUrls = async (candidates) => {
    for (const url of candidates) {
      if (tried.has(url)) continue;
      tried.add(url);
      for (const userAgent of USER_AGENTS) {
        try {
          const page = await fetchPolicyPage(url, userAgent);
          if (page) return page;
        } catch (err) {
          lastError = err;
          console.warn(`Scrape failed for ${url}: ${err.message}`);
          if (err instanceof HttpError && err.statusCode === 422) throw err;
        }
      }
    }
    return null;
  };

  const direct = await tryUrls(urls);
  if (direct) return direct;

  // Last resort for bare homepages: follow privacy links found on the homepage itself.
  const homepage = urls.find((u) => {
    try {
      return new URL(u).pathname === '/';
    } catch {
      return false;
    }
  });
  if (homepage) {
    const discovered = await findPrivacyLinksOnPage(homepage);
    const fromLinks = await tryUrls(discovered);
    if (fromLinks) return fromLinks;
  }

  if (lastError instanceof HttpError) throw lastError;
  throw new HttpError(422, "Couldn't read this app's privacy policy. Try pasting a direct link to the policy page.");
}

// 8b. Stored audits. Every database problem is logged and treated as "not stored".
async function findAudit(filter) {
  if (!dbReady()) return null;
  try {
    return await Audit.findOne(filter).lean();
  } catch (err) {
    console.error('Cache read failed:', err.message);
    return null;
  }
}

function buildAuditUpdate(fields, aliases) {
  const update = {};
  const hasFields = Boolean(fields && typeof fields === 'object' && Object.keys(fields).length > 0);
  if (hasFields) {
    update.$set = fields;
  }
  const uniqueAliases = [...new Set((aliases || []).filter(Boolean))];
  if (uniqueAliases.length > 0) {
    update.$addToSet = { aliases: { $each: uniqueAliases } };
  }
  return { update, hasFields };
}

async function saveAudit(policyKey, fields, aliases) {
  if (!dbReady()) return;
  try {
    const { update, hasFields } = buildAuditUpdate(fields, aliases);
    if (Object.keys(update).length === 0) return;

    await Audit.updateOne({ policyKey }, update, { upsert: hasFields });
  } catch (err) {
    console.error('Failed to save to database cache:', err.message);
  }
}

const isCurrent = (audit) =>
  audit?.schemaVersion === ANALYSIS_SCHEMA_VERSION && Boolean(audit?.analysis?.facts);
const isFresh = (audit, nowMs = Date.now()) =>
  isCurrent(audit) && nowMs - new Date(audit.checkedAt).getTime() < REFRESH_AFTER_MS;

function createAuditService(overrides = {}) {
  const inFlightScans = new Map();
  const deps = {
    findAudit,
    saveAudit,
    findStoreUrl,
    resolvePolicyUrls,
    scrapePolicyText,
    analyzeWithGemini,
    now: () => new Date(),
    ...overrides,
  };

  async function run(input) {
    const aliases = [input.alias];
    const nowMs = deps.now().getTime();

    // 1. Seen this exact app/URL recently: no network, no AI.
    let stored = await deps.findAudit({ aliases: input.alias });
    if (isFresh(stored, nowMs)) return { audit: stored, source: 'cache' };
    let fallback = isCurrent(stored) ? stored : null;

    try {
      let url = input.url;
      if (!url) {
        url = await deps.findStoreUrl(input.name);
        aliases.push(parseInput(url).alias);
        const byStore = await deps.findAudit({ aliases: aliases[1] });
        if (byStore) {
          stored = byStore;
          if (isCurrent(byStore)) fallback = byStore;
        }
        if (isFresh(stored, nowMs)) {
          await deps.saveAudit(stored.policyKey, null, aliases);
          return { audit: stored, source: 'cache' };
        }
      }

      // 2. A different route to a policy we already hold (e.g. another app by the same company).
      const urls = await deps.resolvePolicyUrls(url);
      const byUrl = await deps.findAudit({ policyKey: { $in: urls.map(canonicalUrl) } });
      if (byUrl) {
        stored = byUrl;
        if (isCurrent(byUrl)) fallback = byUrl;
      }
      if (isFresh(stored, nowMs)) {
        await deps.saveAudit(stored.policyKey, null, aliases);
        return { audit: stored, source: 'cache' };
      }

      // 3. Read the page. Unchanged text means the stored clauses still apply.
      const { text, finalUrl } = await deps.scrapePolicyText(urls);
      const policyKey = canonicalUrl(finalUrl);
      const textHash = crypto.createHash('sha256').update(text).digest('hex');
      const byPolicyKey = await deps.findAudit({ policyKey });
      const matched = [byPolicyKey, stored, fallback].find(
        (doc) => isCurrent(doc) && doc.textHash === textHash
      );
      const now = deps.now();

      if (matched) {
        const allAliases = [...aliases, `url:${policyKey}`];
        if (matched.policyKey === policyKey) {
          await deps.saveAudit(policyKey, { checkedAt: now }, allAliases);
          return { audit: { ...matched, checkedAt: now }, source: 'cache' };
        }

        const carried = {
          sourceUrl: finalUrl,
          textHash: matched.textHash,
          analysis: matched.analysis,
          schemaVersion: matched.schemaVersion,
          analyzedAt: matched.analyzedAt,
          checkedAt: now,
        };
        await deps.saveAudit(policyKey, carried, allAliases);
        return { audit: carried, source: 'cache' };
      }

      console.log(`🤖 Requesting clause extraction from Gemini (${text.length} chars)...`);
      const audit = {
        sourceUrl: finalUrl,
        textHash,
        analysis: await deps.analyzeWithGemini(text),
        schemaVersion: ANALYSIS_SCHEMA_VERSION,
        analyzedAt: now,
        checkedAt: now,
      };
      await deps.saveAudit(policyKey, audit, [...aliases, `url:${policyKey}`]);
      return { audit, source: 'live' };
    } catch (err) {
      // A refresh that fails shouldn't take away an audit we already have.
      const usableFallback = [stored, fallback].find((doc) => isCurrent(doc));
      if (usableFallback) {
        console.warn(`Refresh failed, serving stored audit: ${err.message}`);
        return { audit: usableFallback, source: 'cache' };
      }
      throw err;
    }
  }

  return {
    getAudit(rawQuery) {
      const input = parseInput(rawQuery);
      const existing = inFlightScans.get(input.alias);
      if (existing) return existing;

      const task = run(input).finally(() => inFlightScans.delete(input.alias));
      inFlightScans.set(input.alias, task);
      return task;
    },
  };
}

const defaultAuditService = createAuditService();

// Returns { audit, source }. `source` is 'cache' when the AI was not needed.
function getAudit(rawQuery) {
  return defaultAuditService.getAudit(rawQuery);
}

// 9. Gemini extraction schema.
// Gemini extracts FACTS ONLY — presence + contextual severity per fact,
// a summary, and red flags. It never assigns a numeric score; that's
// computed deterministically in computePersonalizedScore() above.
const FACT_PROPERTIES = FACT_KEYS.reduce((acc, key) => {
  acc[key] = {
    type: 'object',
    properties: {
      present: { type: 'boolean' },
      severity: { type: 'string', enum: SEVERITY_LEVELS },
      evidence: { type: 'string' },
    },
    required: ['present', 'severity', 'evidence'],
  };
  return acc;
}, {});

const ANALYSIS_SCHEMA = {
  type: 'object',
  properties: {
    appName: { type: 'string' },
    effectiveDate: { type: 'string' },
    summary: { type: 'string' },
    facts: {
      type: 'object',
      properties: FACT_PROPERTIES,
      required: FACT_KEYS,
    },
    rawRedFlags: {
      type: 'array',
      items: { type: 'string' },
      description: 'Short, specific paraphrases of concerning clauses found in the text.',
    },
  },
  required: ['appName', 'effectiveDate', 'summary', 'facts', 'rawRedFlags'],
};

function validateParsedAnalysis(parsed) {
  if (!parsed || typeof parsed !== 'object') return false;
  if (typeof parsed.appName !== 'string' || typeof parsed.summary !== 'string') return false;
  if (!parsed.facts || typeof parsed.facts !== 'object') return false;

  for (const key of FACT_KEYS) {
    const entry = parsed.facts[key];
    if (!entry || typeof entry.present !== 'boolean' || !SEVERITY_LEVELS.includes(entry.severity)) {
      return false;
    }
  }

  if (!Array.isArray(parsed.rawRedFlags)) return false;
  return true;
}

async function analyzeWithGemini(text) {
  if (!process.env.GEMINI_API_KEY) {
    throw new HttpError(503, 'AI analysis service is not configured.');
  }

  const model = genAI.getGenerativeModel({
    model: 'gemini-3.5-flash-lite',
    generationConfig: {
      responseMimeType: 'application/json',
      responseSchema: ANALYSIS_SCHEMA,
    },
  });

  const prompt = `
    You are extracting structured facts from a privacy policy. Read the text below and
    return ONLY a JSON object matching the required schema exactly — no markdown, no
    commentary, no extra fields, and no overall score (that is computed separately).

    For EACH fact in "facts", set:
    - "present": true only if the policy text actually states or clearly implies this
      practice. If it's not mentioned, set present to false rather than guessing true.
    - "severity": how serious this practice is IN CONTEXT, one of "none" | "low" |
      "medium" | "high". Use "none" whenever present is false. When present is true,
      judge severity by scope and control the user has:
        * "low"    -> optional/limited scope, clear and easy opt-out or opt-in.
        * "medium" -> meaningful scope, opt-out exists but is default-on or buried.
        * "high"   -> broad scope, mandatory, no meaningful opt-out, or an especially
                      sensitive category (e.g. biometrics, precise location combined
                      with third-party sharing, indefinite retention with no deletion path).

    - "evidence": when present is true, copy the ONE sentence from the policy that best
      shows it, character for character (max 400 characters). Otherwise "".

    "effectiveDate": the policy's effective or last-updated date exactly as written
    in the text, or "" if there is none.

    "rawRedFlags" should be short, specific, human-readable paraphrases of concerning
    clauses (not verbatim quotes).

    Privacy Policy Text:
    ${text}
  `;

  const result = await model.generateContent(prompt);
  const responseText = result.response.text();

  let parsed;
  try {
    parsed = JSON.parse(responseText);
  } catch (err) {
    throw new Error('Gemini returned a non-JSON or malformed response.');
  }

  if (!validateParsedAnalysis(parsed)) {
    throw new Error('Gemini response did not match the expected extraction schema.');
  }

  return keepOnlyRealQuotes(parsed, text);
}

// Never show a "quote" the model made up: it must really appear in the policy.
function keepOnlyRealQuotes(analysis, text) {
  const simplify = (v) =>
    String(v || '')
      .toLowerCase()
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201c\u201d]/g, '"')
      .replace(/\s+/g, ' ')
      .trim()
      .replace(/^["']+|["'.]+$/g, '');
  const haystack = simplify(text);
  const isReal = (quote) => simplify(quote).length > 0 && haystack.includes(simplify(quote));

  for (const key of FACT_KEYS) {
    const entry = analysis.facts[key];
    if (!entry.present) {
      entry.severity = 'none';
      entry.evidence = '';
    } else {
      entry.evidence = isReal(entry.evidence) ? entry.evidence.trim().slice(0, 600) : '';
    }
  }
  analysis.effectiveDate = isReal(analysis.effectiveDate) ? analysis.effectiveDate.trim() : '';
  return analysis;
}

// 10. Routes

app.get('/', (req, res) => {
  res.send('PolAI Backend is up and running!');
});

// Quick diagnosis: which dependencies are configured/connected (no secrets)
app.get('/health', (req, res) => {
  res.json({ database: dbReady(), geminiKeySet: Boolean(process.env.GEMINI_API_KEY) });
});

// Live App Search Endpoint (iTunes primary, Google Play fallback for Android-only apps)
app.get('/api/search', async (req, res) => {
  const { q } = req.query;
  if (!q || !String(q).trim()) {
    return res.json([]);
  }
  const term = String(q).trim();

  let suggestions = [];
  try {
    const response = await axios.get('https://itunes.apple.com/search', {
      params: {
        term,
        entity: 'software',
        limit: 5,
      },
      timeout: 5000,
    });

    suggestions = (response.data.results || []).map((item) => ({
      id: item.trackId,
      name: item.trackName,
      developer: item.sellerName,
      icon: item.artworkUrl100,
      privacyUrl: item.trackViewUrl,
    }));
  } catch (err) {
    console.warn('iTunes search suggestions error:', err.message);
  }

  if (suggestions.length < 3) {
    try {
      const gplay = await getGplay();
      const playHits = await gplay.search({ term, num: 5 });
      const seen = new Set(suggestions.map((s) => s.name.toLowerCase()));
      for (const hit of playHits || []) {
        if (!hit.title || seen.has(hit.title.toLowerCase())) continue;
        seen.add(hit.title.toLowerCase());
        suggestions.push({
          id: hit.appId,
          name: hit.title,
          developer: hit.developer,
          icon: hit.icon,
          privacyUrl: hit.url,
        });
        if (suggestions.length >= 5) break;
      }
    } catch (err) {
      console.warn('Google Play search suggestions error:', err.message);
    }
  }

  return res.json(suggestions);
});

// Scans that need the AI (or fail) are limited more tightly than anything else.
// Answers served from the database don't count.
const scanLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  requestWasSuccessful: (req, res) => res.locals.fromCache === true,
  message: { error: 'Too many new scans. Please wait a few minutes.' },
});

// Main Privacy Policy Scan & Analysis Endpoint
function formatAuditResponse(audit, source, preferences) {
  const { facts } = audit.analysis;
  return {
    source,
    data: {
      ...audit.analysis,
      sourceUrl: audit.sourceUrl,
      textHash: audit.textHash,
      analyzedAt: audit.analyzedAt,
      privacyScore: computePersonalizedScore(facts, preferences),
      violations: computeViolations(facts, preferences), // strings: older app builds rely on this
    },
  };
}

app.post('/api/analyze', scanLimiter, async (req, res) => {
  const { url, query, preferences } = req.body || {};
  const targetQuery = String(query || url || '').trim();

  if (!targetQuery || targetQuery.length > 2000) {
    return res.status(400).json({ error: 'Please provide a URL or search query.' });
  }

  try {
    const { audit, source } = await getAudit(targetQuery);
    res.locals.fromCache = source === 'cache';
    return res.json(formatAuditResponse(audit, source, preferences));
  } catch (error) {
    console.error('Error during scan:', error.message);
    const status = Number.isInteger(error.statusCode) ? error.statusCode : 500;
    return res.status(status).json({ error: error.message || 'An error occurred during analysis.' });
  }
});

// 11. Start Server
if (require.main === module) {
  connectDb();
  app.listen(PORT, () => {
    console.log(`PolAI backend running on port ${PORT}`);
  });
}

module.exports = {
  app,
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
  formatAuditResponse,
};
