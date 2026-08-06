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
    .then(() => console.log('✅ Connected to MongoDB Atlas Cloud Database'))
    .catch((err) => console.error('❌ MongoDB Connection Error:', err.message));
}

// MongoDB Cache Schema
// NOTE: We only cache the *app-level* facts (preference-independent). Violations
// are computed per-request from whichever preferences the caller sends, so a
// cache hit still reflects that user's current settings instead of whoever
// scanned the app first.
const PolicySchema = new mongoose.Schema({
  query: { type: String, required: true, unique: true },
  url: String,
  analysis: Object, // { appName, summary, privacyScore, facts, rawRedFlags }
  createdAt: { type: Date, default: Date.now, expires: '7d' }, // 7 days auto-expire
});

const Policy = mongoose.models.Policy || mongoose.model('Policy', PolicySchema);

// 4. Initialize Gemini AI Client
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY || '');

// 5. Preference <-> Fact mapping
// Keys here must match UserPreferences (settings.tsx) on the left and
// the `facts` object we ask Gemini to return on the right.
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

function computeViolations(facts, preferences) {
  if (!facts) return [];
  const activePrefs = preferences && Object.keys(preferences).length ? preferences : DEFAULT_PREFERENCES;
  const violations = [];

  for (const [prefKey, { factKey, message }] of Object.entries(PREFERENCE_TO_FACT)) {
    if (activePrefs[prefKey] === true && facts[factKey] === true) {
      violations.push(message);
    }
  }
  return violations;
}

// 6. Helper: Ensure string is a full valid URL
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

// 7. Web Scraper Function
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

// 8. Gemini analysis with a strict, locked-down JSON schema.
// This is preference-independent — it only describes what the app DOES.
// Violations against a specific user's preferences are computed separately.
const ANALYSIS_SCHEMA = {
  type: 'object',
  properties: {
    appName: { type: 'string' },
    summary: { type: 'string' },
    privacyScore: {
      type: 'integer',
      description: '0-100 where 100 = excellent privacy practices and 0 = terrible.',
    },
    facts: {
      type: 'object',
      properties: {
        sellsOrSharesData: { type: 'boolean' },
        tracksLocation: { type: 'boolean' },
        usesDataForAiTraining: { type: 'boolean' },
        readsClipboard: { type: 'boolean' },
        collectsBiometrics: { type: 'boolean' },
        usesAdIdentifiers: { type: 'boolean' },
        syncsContacts: { type: 'boolean' },
        retainsDataIndefinitely: { type: 'boolean' },
      },
      required: [
        'sellsOrSharesData',
        'tracksLocation',
        'usesDataForAiTraining',
        'readsClipboard',
        'collectsBiometrics',
        'usesAdIdentifiers',
        'syncsContacts',
        'retainsDataIndefinitely',
      ],
    },
    rawRedFlags: {
      type: 'array',
      items: { type: 'string' },
      description: 'Short, specific quotes or close paraphrases of concerning clauses found in the text.',
    },
  },
  required: ['appName', 'summary', 'privacyScore', 'facts', 'rawRedFlags'],
};

async function analyzeWithGemini(text) {
  const model = genAI.getGenerativeModel({
    model: 'gemini-3.5-flash-lite',
    generationConfig: {
      responseMimeType: 'application/json',
      responseSchema: ANALYSIS_SCHEMA,
    },
  });

  const prompt = `
    You are auditing a privacy policy. Read the text below and return ONLY a JSON object
    matching the required schema exactly — no markdown, no commentary, no extra fields.

    Guidance:
    - "facts" booleans must reflect what the policy text actually states or clearly implies.
      If something is not mentioned, set it to false rather than guessing true.
    - "privacyScore" should reflect overall data-handling quality: fewer/less severe
      practices in "facts" and "rawRedFlags" => higher score.
    - "rawRedFlags" should be short, specific, human-readable descriptions of concerning
      clauses (paraphrased, not verbatim quotes).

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

  if (!parsed.facts || !parsed.appName || typeof parsed.privacyScore !== 'number') {
    throw new Error('Gemini response did not match the expected analysis schema.');
  }

  return parsed;
}

// 9. Routes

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
      title: app.trackName,
      bundleId: app.bundleId,
      developer: app.sellerName,
      icon: app.artworkUrl100,
      url: app.trackViewUrl,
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
    // Check MongoDB Cache First (cache holds facts/summary only, not violations)
    const cachedPolicy = await Policy.findOne({ query: targetQuery.toLowerCase() });
    if (cachedPolicy) {
      console.log(`⚡ [CACHE HIT] Returning stored audit from MongoDB for: ${targetQuery}`);
      const violations = computeViolations(cachedPolicy.analysis.facts, preferences);
      return res.json({
        source: 'cache',
        data: { ...cachedPolicy.analysis, violations },
      });
    }

    console.log(`🌐 [CACHE MISS] Scraping URL: ${targetQuery}`);

    // Perform Live Scrape
    const { text, finalUrl } = await scrapePolicyText(targetQuery);

    console.log(`🤖 Requesting clause analysis from Gemini (${text.length} chars)...`);
    const coreAnalysis = await analyzeWithGemini(text);

    // Save the preference-independent core analysis to cache
    try {
      await Policy.create({
        query: targetQuery.toLowerCase(),
        url: finalUrl,
        analysis: coreAnalysis,
      });
      console.log(`💾 Saved analysis to MongoDB Atlas for: ${targetQuery}`);
    } catch (dbErr) {
      console.error('Failed to save to database cache:', dbErr.message);
    }

    const violations = computeViolations(coreAnalysis.facts, preferences);

    return res.json({
      source: 'live',
      data: { ...coreAnalysis, violations },
    });
  } catch (error) {
    console.error('Error during live scan:', error.message);
    return res.status(500).json({ error: error.message || 'An error occurred during analysis.' });
  }
});

// 10. Start Server
app.listen(PORT, () => {
  console.log(`PolAI backend running on port ${PORT}`);
});
