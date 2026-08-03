require('dotenv').config();
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const cheerio = require('cheerio');
const fs = require('fs');
const path = require('path');
const { Mistral } = require('@mistralai/mistralai');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

const mistral = new Mistral({ apiKey: process.env.MISTRAL_API_KEY });
const CACHE_FILE = path.join(__dirname, 'cache.json');

// --- Cache Helpers ---
function loadCache() {
  if (fs.existsSync(CACHE_FILE)) {
    try {
      return JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
    } catch (err) {
      console.error('Failed to parse cache.json:', err.message);
      return {};
    }
  }
  return {};
}

function saveToCache(key, data) {
  const cache = loadCache();
  cache[key] = data;
  try {
    fs.writeFileSync(CACHE_FILE, JSON.stringify(cache, null, 2), 'utf8');
    console.log(` Saved analysis to cache for key: ${key}`);
  } catch (err) {
    console.error('Failed to write to cache.json:', err.message);
  }
}

function normalizeUrlKey(url) {
  return url
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/$/, '');
}

// --- Dynamic Scoring Engine ---
function calculatePersonalizedScore(facts, preferences) {
  let score = 100;
  const violations = [];

  if (preferences.blockDataSharing && facts.sellsOrSharesData) {
    score -= 20;
    violations.push("Shares or sells personal data with 3rd-party advertisers/brokers.");
  }

  if (preferences.blockLocationTracking && facts.tracksLocation) {
    score -= 15;
    violations.push("Collects location data (precise GPS, IP address, or background).");
  }

  if (preferences.blockAiTraining && facts.usesDataForAiTraining) {
    score -= 15;
    violations.push("Uses user content to train AI or machine learning models.");
  }

  if (preferences.blockClipboardAccess && facts.readsClipboard) {
    score -= 10;
    violations.push("Accesses device clipboard or sensitive system sensors.");
  }

  if (preferences.blockBiometrics && facts.collectsBiometrics) {
    score -= 15;
    violations.push("Collects biometric or face/voice recognition data.");
  }

  if (preferences.blockAdIdentifiers && facts.usesAdIdentifiers) {
    score -= 10;
    violations.push("Tracks cross-app behavior using Device/Ad Identifiers (IDFA/AAID).");
  }

  if (preferences.blockContactSync && facts.syncsContacts) {
    score -= 10;
    violations.push("Scans or syncs phone contacts and social graph.");
  }

  if (preferences.blockIndefiniteRetention && facts.retainsDataIndefinitely) {
    score -= 15;
    violations.push("Retains user data indefinitely even after account deletion.");
  }

  return {
    finalScore: Math.max(0, score),
    violations
  };
}

// --- Store Search Helpers ---
async function searchPlayStore(q) {
  const url = `https://play.google.com/store/search?q=${encodeURIComponent(q)}&c=apps`;
  const response = await axios.get(url, {
    headers: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Accept-Language': 'en-US,en;q=0.9'
    },
    timeout: 5000
  });

  const $ = cheerio.load(response.data);
  const apps = [];

  $('a[href*="/store/apps/details?id="]').each((_, el) => {
    const href = $(el).attr('href');
    if (!href) return;
    const match = href.match(/id=([^&]+)/);
    if (!match) return;
    const appId = match[1];

    if (apps.some(a => a.id === appId)) return;

    const container = $(el).closest('div');
    const name = container.find('span').first().text().trim() || appId;

    apps.push({
      id: appId,
      name: name,
      developer: 'Google Play Store',
      icon: '',
      privacyUrl: `https://play.google.com/store/apps/details?id=${appId}`
    });
  });

  if (apps.length === 0) {
    throw new Error('No results parsed from Play Store');
  }

  return apps.slice(0, 5);
}

async function searchITunes(q) {
  const response = await axios.get(
    `https://itunes.apple.com/search?term=${encodeURIComponent(q)}&entity=software&limit=5`
  );

  return response.data.results.map(item => ({
    id: item.trackId,
    name: item.trackName,
    developer: item.artistName,
    icon: item.artworkUrl60 || item.artworkUrl100,
    privacyUrl: item.privacyPolicyUrl || item.sellerUrl || item.trackViewUrl
  }));
}

// --- App Store Autocomplete Endpoint with Fallback ---
app.get('/api/search', async (req, res) => {
  const { q } = req.query;
  if (!q || q.trim().length < 2) return res.json([]);

  // 1. Try Play Store Search first
  try {
    console.log(`[SEARCH] Attempting Google Play Store query for: "${q}"`);
    const playResults = await searchPlayStore(q);
    return res.json(playResults);
  } catch (playErr) {
    console.warn(`[SEARCH] Google Play Store search failed (${playErr.message}). Falling back to iTunes Search API...`);
  }

  // 2. Fallback to iTunes Search API
  try {
    const iTunesResults = await searchITunes(q);
    return res.json(iTunesResults);
  } catch (iTunesErr) {
    console.error('iTunes Search API Error:', iTunesErr.message);
    return res.status(500).json({ error: 'Search failed on both Play Store and iTunes.' });
  }
});

// --- Health Check ---
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'PolAI Backend is up and running!' });
});

// --- Privacy Policy Analysis Endpoint ---
app.post('/api/analyze', async (req, res) => {
  const { url, preferences } = req.body;

  if (!url) {
    return res.status(400).json({ error: 'Please provide a valid URL or select an app.' });
  }

  const userPrefs = preferences || {};
  const normalizedKey = normalizeUrlKey(url);
  const cache = loadCache();

  let parsedData = null;

  // 1. Check for Cache Hit
  const matchingCacheKey = Object.keys(cache).find(k =>
    normalizedKey.includes(k) || k.includes(normalizedKey)
  );

  if (matchingCacheKey) {
    console.log(` [CACHE HIT] Returning stored audit for: ${matchingCacheKey}`);
    parsedData = cache[matchingCacheKey];
  } else {
    // 2. Cache Miss -> Run Scraper & Mistral Pipeline
    try {
      console.log(` [CACHE MISS] Scraping URL: ${url}`);
      const pageResponse = await axios.get(url, {
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        },
        timeout: 10000
      });

      const $ = cheerio.load(pageResponse.data);
      $('script, style, nav, footer, header, iframe').remove();
      const cleanText = $('body').text().replace(/\s+/g, ' ').trim().slice(0, 14000);

      if (cleanText.length < 200) {
        return res.status(400).json({
          error: 'Unable to extract text from this page. Ensure the link points directly to legal text.'
        });
      }

      console.log(` Sending ${cleanText.length} characters to Mistral AI...`);
      const prompt = `
You are an objective legal data extractor. Analyze the following privacy policy and extract factual boolean flags.
Return ONLY a JSON object with no markdown formatting:

{
  "appName": "Extracted App Name",
  "summary": "Brief 2-sentence summary of overall privacy behavior.",
  "facts": {
    "sellsOrSharesData": true/false (shared with ad networks, brokers, or marketing partners),
    "tracksLocation": true/false (collects GPS, IP location, or background location),
    "usesDataForAiTraining": true/false (user content used to train AI models),
    "readsClipboard": true/false (reads clipboard or system sensors),
    "collectsBiometrics": true/false (collects faceprints, voiceprints, or biometric scans),
    "usesAdIdentifiers": true/false (tracks via IDFA, AAID, or device ad IDs),
    "syncsContacts": true/false (reads or uploads address book/contacts),
    "retainsDataIndefinitely": true/false (retains data after account deletion beyond basic legal requirements)
  },
  "rawRedFlags": [
    "List specific concerning clauses or quotes"
  ]
}

TEXT:
${cleanText}
`;

      const chatResponse = await mistral.chat.complete({
        model: 'mistral-small-latest',
        messages: [{ role: 'user', content: prompt }],
        responseFormat: { type: 'json_object' }
      });

      parsedData = JSON.parse(chatResponse.choices[0].message.content);
      saveToCache(normalizedKey, parsedData);

    } catch (error) {
      console.error('Error during live scan:', error.message);
      return res.status(500).json({ error: 'Failed to analyze policy. Ensure the URL is valid.' });
    }
  }

  const evaluation = calculatePersonalizedScore(parsedData.facts || {}, userPrefs);

  return res.json({
    appName: parsedData.appName || 'Unknown App',
    summary: parsedData.summary || 'No summary available.',
    privacyScore: evaluation.finalScore,
    violations: evaluation.violations,
    rawRedFlags: parsedData.rawRedFlags || [],
    facts: parsedData.facts || {}
  });
});

app.listen(PORT, () => {
  console.log(`PolAI backend running on http://localhost:${PORT}`);
});
