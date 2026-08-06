require('dotenv').config();
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const cheerio = require('cheerio');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');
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
const MONGODB_URI = process.env.MONGODB_URI;

if (!MONGODB_URI) {
  console.error('❌ MongoDB Connection Error: MONGODB_URI environment variable is missing!');
} else {
  mongoose
    .connect(MONGODB_URI)
    .then(async () => {
      console.log('✅ Connected to MongoDB Atlas Cloud Database');
      await cleanupStaleIndexes();
    })
    .catch((err) => console.error('❌ MongoDB Connection Error:', err.message));
}

// Drops any index on the policies collection that isn't defined by the current
// PolicySchema (e.g. leftover unique indexes from an earlier schema version,
// like a stray "urlKey" field that no longer exists but still enforces
// uniqueness on `null`, breaking every insert after the first).
async function cleanupStaleIndexes() {
  const expectedIndexNames = new Set(['_id_', 'query_1']);
  try {
    const existingIndexes = await Policy.collection.indexes();
    for (const idx of existingIndexes) {
      if (!expectedIndexNames.has(idx.name)) {
        console.warn(`⚠️  Dropping stale index "${idx.name}" not present in current schema...`);
        await Policy.collection.dropIndex(idx.name);
        console.log(`🧹 Dropped stale index: ${idx.name}`);
      }
    }
  } catch (err) {
    console.warn('Index cleanup skipped:', err.message);
  }
}

// Bump this whenever the shape of `analysis` (facts/severity/fields) changes.
// Cached documents tagged with an older version are treated as a cache MISS
// rather than being read with assumptions that no longer hold.
const ANALYSIS_SCHEMA_VERSION = 2;

// MongoDB Cache Schema
// NOTE: We only cache the *app-level* facts (preference-independent). Violations
// and the final score are computed per-request from whichever preferences the
// caller sends, so a cache hit still reflects that user's current settings
// instead of whoever scanned the app first.
const PolicySchema = new mongoose.Schema({
  query: { type: String, required: true, unique: true },
  url: String,
  analysis: Object, // { appName, summary, facts, rawRedFlags } -- no score stored, computed on read
  schemaVersion: { type: Number, default: ANALYSIS_SCHEMA_VERSION },
  createdAt: { type: Date, default: Date.now, expires: '7d' }, // 7 days auto-expire
});

const Policy = mongoose.models.Policy || mongoose.model('Policy', PolicySchema);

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
function computePersonalizedScore(facts, preferences) {
  const activePrefs = preferences && Object.keys(preferences).length ? preferences : DEFAULT_PREFERENCES;
  let weightedDeduction = 0;

  for (const [prefKey, { factKey }] of Object.entries(PREFERENCE_TO_FACT)) {
    if (activePrefs[prefKey] !== true) continue; // user doesn't care about this boundary -> ignore it
    const severity = facts?.[factKey]?.severity || 'none';
    const multiplier = SEVERITY_MULTIPLIERS[severity] ?? 0;
    weightedDeduction += (FACT_WEIGHTS[factKey] || 0) * multiplier;
  }

  const score = 100 * (1 - weightedDeduction / TOTAL_FACT_WEIGHT);
  return Math.max(0, Math.min(100, Math.round(score)));
}

function computeViolations(facts, preferences) {
  if (!facts) return [];
  const activePrefs = preferences && Object.keys(preferences).length ? preferences : DEFAULT_PREFERENCES;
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


// 7. Helper: Ensure string is a full valid URL
function normalizeUrl(input) {
  let str = input.trim().toLowerCase();

  if (str.startsWith('http://') || str.startsWith('https://')) {
    return str;
  }
  if (str.includes('.')) {
    return `https://${str}`;
  }
  return `https://www.${str}.com`;
}

// 8. Web Scraper Function
async function scrapePolicyText(rawQuery) {
  const targetUrl = normalizeUrl(rawQuery);
  const headers = {
    'User-Agent':
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
  };

  // Primary Scrape Attempt
  try {
    const pageResponse = await axios.get(targetUrl, {
      headers,
      timeout: 10000,
      maxRedirects: 5,
    });
    const $ = cheerio.load(pageResponse.data);

    // If Apple App Store URL, try pulling explicit privacy link from the page
    if (targetUrl.includes('apps.apple.com')) {
      const appStorePrivacyLink = $('a[href*="privacy"]').attr('href');
      if (appStorePrivacyLink && !appStorePrivacyLink.includes('apps.apple.com')) {
        return await scrapePolicyText(appStorePrivacyLink);
      }
    }

    $('script, style, nav, footer, header, iframe, noscript').remove();
    const text = $('body').text().replace(/\s+/g, ' ').trim().slice(0, 30000);

    if (text.length >= 200) {
      return { text, finalUrl: targetUrl };
    }
  } catch (err) {
    console.warn(`Primary scrape failed for ${targetUrl}, attempting fallback privacy route...`);
  }

  // Fallback Scrape Attempt: Append /privacy safely
  if (!targetUrl.endsWith('/privacy')) {
    const cleanUrl = targetUrl.replace(/\/$/, '');
    const privacyUrl = `${cleanUrl}/privacy`;

    try {
      const pageResponse = await axios.get(privacyUrl, { headers, timeout: 10000 });
      const $ = cheerio.load(pageResponse.data);
      $('script, style, nav, footer, header, iframe, noscript').remove();
      const text = $('body').text().replace(/\s+/g, ' ').trim().slice(0, 30000);

      if (text.length >= 200) {
        return { text, finalUrl: privacyUrl };
      }
    } catch (err) {
      console.warn(`Fallback privacy path failed for ${privacyUrl}`);
    }
  }

  throw new Error('Unable to extract sufficient policy text from this link or domain.');
}

// 9. Gemini extraction schema.
// Gemini extracts FACTS ONLY — presence + contextual severity per fact,
// a summary, and red flags. It never assigns a numeric score; that's
// computed deterministically in computeObjectiveScore() above.
const FACT_PROPERTIES = FACT_KEYS.reduce((acc, key) => {
  acc[key] = {
    type: 'object',
    properties: {
      present: { type: 'boolean' },
      severity: { type: 'string', enum: SEVERITY_LEVELS },
    },
    required: ['present', 'severity'],
  };
  return acc;
}, {});

const ANALYSIS_SCHEMA = {
  type: 'object',
  properties: {
    appName: { type: 'string' },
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
  required: ['appName', 'summary', 'facts', 'rawRedFlags'],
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

  return parsed;
}

// 10. Routes

app.get('/', (req, res) => {
  res.send('PolAI Backend is up and running!');
});

// Live iTunes App Search Endpoint
app.get('/api/search', async (req, res) => {
  const { q } = req.query;
  if (!q || q.trim().length === 0) {
    return res.json([]);
  }

  try {
    const response = await axios.get('https://itunes.apple.com/search', {
      params: {
        term: q,
        entity: 'software',
        limit: 5,
      },
      timeout: 5000,
    });

    const suggestions = (response.data.results || []).map((app) => ({
      id: app.trackId,
      name: app.trackName,
      developer: app.sellerName,
      icon: app.artworkUrl100,
      privacyUrl: app.trackViewUrl,
    }));

    return res.json(suggestions);
  } catch (err) {
    console.error('iTunes search suggestions error:', err.message);
    return res.status(500).json({ error: 'Failed to fetch search suggestions.' });
  }
});

// Main Privacy Policy Scan & Analysis Endpoint
app.post('/api/analyze', async (req, res) => {
  const { url, query, preferences } = req.body;
  const targetQuery = (query || url || '').trim();

  if (!targetQuery) {
    return res.status(400).json({ error: 'Please provide a URL or search query.' });
  }

  try {
    // Check MongoDB Cache First (cache holds facts/summary only — no score)
    const cachedPolicy = await Policy.findOne({ query: targetQuery.toLowerCase() });
    const cacheIsCurrent = cachedPolicy && cachedPolicy.schemaVersion === ANALYSIS_SCHEMA_VERSION;

    if (cacheIsCurrent) {
      console.log(`⚡ [CACHE HIT] Returning stored audit from MongoDB for: ${targetQuery}`);
      const objectiveScore = computeObjectiveScore(cachedPolicy.analysis.facts);
      const violations = computeViolations(cachedPolicy.analysis.facts, preferences);
      const privacyScore = personalizeScore(objectiveScore, violations.length);
      return res.json({
        source: 'cache',
        data: { ...cachedPolicy.analysis, privacyScore, violations },
      });
    }

    if (cachedPolicy && !cacheIsCurrent) {
      console.log(
        `♻️  Cached entry for "${targetQuery}" is schema v${cachedPolicy.schemaVersion ?? 'unversioned'}, ` +
        `current is v${ANALYSIS_SCHEMA_VERSION} — re-scanning instead of trusting stale shape.`
      );
    } else {
      console.log(`🌐 [CACHE MISS] Scraping URL: ${targetQuery}`);
    }

    // Perform Live Scrape
    const { text, finalUrl } = await scrapePolicyText(targetQuery);

    console.log(`🤖 Requesting clause extraction from Gemini (${text.length} chars)...`);
    const coreAnalysis = await analyzeWithGemini(text);

    // Save the preference-independent core analysis (facts only, no score) to cache.
    // Upsert rather than create: if a schema-stale entry already exists for this
    // query (unique index on `query`), this overwrites it in place — a plain
    // create() would instead throw a duplicate key error.
    try {
      await Policy.findOneAndUpdate(
        { query: targetQuery.toLowerCase() },
        {
          $set: {
            url: finalUrl,
            analysis: coreAnalysis,
            schemaVersion: ANALYSIS_SCHEMA_VERSION,
            createdAt: new Date(), // reset the 7-day TTL clock on refresh
          },
        },
        { upsert: true, returnDocument: 'after' }
      );
      console.log(`💾 Saved analysis to MongoDB Atlas for: ${targetQuery} (schema v${ANALYSIS_SCHEMA_VERSION})`);
    } catch (dbErr) {
      console.error('Failed to save to database cache:', dbErr.message);
    }

    const objectiveScore = computeObjectiveScore(coreAnalysis.facts);
    const violations = computeViolations(coreAnalysis.facts, preferences);
    const privacyScore = personalizeScore(objectiveScore, violations.length);

    return res.json({
      source: 'live',
      data: { ...coreAnalysis, privacyScore, violations },
    });
  } catch (error) {
    console.error('Error during live scan:', error.message);
    return res.status(500).json({ error: error.message || 'An error occurred during analysis.' });
  }
});

// 11. Start Server
app.listen(PORT, () => {
  console.log(`PolAI backend running on port ${PORT}`);
});
