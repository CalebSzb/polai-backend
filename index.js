require('dotenv').config();[cite: 10]
const express = require('express');[cite: 10]
const cors = require('cors');[cite: 10]
const axios = require('axios');[cite: 10]
const cheerio = require('cheerio');[cite: 10]
const fs = require('fs');[cite: 10]
const path = require('path');[cite: 10]
const { Mistral } = require('@mistralai/mistralai');[cite: 10]

const app = express();[cite: 10]
const PORT = process.env.PORT || 3000;[cite: 7, 10]

app.use(cors());[cite: 10]
app.use(express.json());[cite: 10]

const mistral = new Mistral({ apiKey: process.env.MISTRAL_API_KEY });[cite: 7, 10]
const CACHE_FILE = path.join(__dirname, 'cache.json');[cite: 10]

// --- Cache Helpers ---[cite: 10]
function loadCache() {[cite: 10]
  if (fs.existsSync(CACHE_FILE)) {[cite: 10]
    try {[cite: 10]
      return JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));[cite: 10]
    } catch (err) {[cite: 10]
      console.error('Failed to parse cache.json:', err.message);[cite: 10]
      return {};[cite: 10]
    }
  }
  return {};[cite: 10]
}

function saveToCache(key, data) {[cite: 10]
  const cache = loadCache();[cite: 10]
  cache[key] = data;[cite: 10]
  try {[cite: 10]
    fs.writeFileSync(CACHE_FILE, JSON.stringify(cache, null, 2), 'utf8');[cite: 10]
    console.log(` Saved analysis to cache for key: ${key}`);[cite: 10]
  } catch (err) {[cite: 10]
    console.error('Failed to write to cache.json:', err.message);[cite: 10]
  }
}

function normalizeUrlKey(url) {[cite: 10]
  return url[cite: 10]
    .toLowerCase()[cite: 10]
    .replace(/^https?:\/\//, '')[cite: 10]
    .replace(/^www\./, '')[cite: 10]
    .replace(/\/$/, '');[cite: 10]
}

// --- Dynamic Scoring Engine ---[cite: 10]
function calculatePersonalizedScore(facts, preferences) {[cite: 10]
  let score = 100;[cite: 10]
  const violations = [];[cite: 10]

  if (preferences.blockDataSharing && facts.sellsOrSharesData) {[cite: 10]
    score -= 20;[cite: 10]
    violations.push("Shares or sells personal data with 3rd-party advertisers/brokers.");[cite: 10]
  }

  if (preferences.blockLocationTracking && facts.tracksLocation) {[cite: 10]
    score -= 15;[cite: 10]
    violations.push("Collects location data (precise GPS, IP address, or background).");[cite: 10]
  }

  if (preferences.blockAiTraining && facts.usesDataForAiTraining) {[cite: 10]
    score -= 15;[cite: 10]
    violations.push("Uses user content to train AI or machine learning models.");[cite: 10]
  }

  if (preferences.blockClipboardAccess && facts.readsClipboard) {[cite: 10]
    score -= 10;[cite: 10]
    violations.push("Accesses device clipboard or sensitive system sensors.");[cite: 10]
  }

  if (preferences.blockBiometrics && facts.collectsBiometrics) {[cite: 10]
    score -= 15;[cite: 10]
    violations.push("Collects biometric or face/voice recognition data.");[cite: 10]
  }

  if (preferences.blockAdIdentifiers && facts.usesAdIdentifiers) {[cite: 10]
    score -= 10;[cite: 10]
    violations.push("Tracks cross-app behavior using Device/Ad Identifiers (IDFA/AAID).");[cite: 10]
  }

  if (preferences.blockContactSync && facts.syncsContacts) {[cite: 10]
    score -= 10;[cite: 10]
    violations.push("Scans or syncs phone contacts and social graph.");[cite: 10]
  }

  if (preferences.blockIndefiniteRetention && facts.retainsDataIndefinitely) {[cite: 10]
    score -= 15;[cite: 10]
    violations.push("Retains user data indefinitely even after account deletion.");[cite: 10]
  }

  return {[cite: 10]
    finalScore: Math.max(0, score),[cite: 10]
    violations[cite: 10]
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
    `https://itunes.apple.com/search?term=${encodeURIComponent(q)}&entity=software&limit=5`[cite: 10]
  );

  return response.data.results.map(item => ({[cite: 10]
    id: item.trackId,[cite: 10]
    name: item.trackName,[cite: 10]
    developer: item.artistName,[cite: 10]
    icon: item.artworkUrl60 || item.artworkUrl100,[cite: 10]
    privacyUrl: item.privacyPolicyUrl || item.sellerUrl || item.trackViewUrl[cite: 10]
  }));
}

// --- App Store Autocomplete Endpoint with Fallback ---
app.get('/api/search', async (req, res) => {[cite: 10]
  const { q } = req.query;[cite: 10]
  if (!q || q.trim().length < 2) return res.json([]);[cite: 10]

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
    console.error('iTunes Search API Error:', iTunesErr.message);[cite: 10]
    return res.status(500).json({ error: 'Search failed on both Play Store and iTunes.' });
  }
});

// --- Health Check ---[cite: 10]
app.get('/api/health', (req, res) => {[cite: 10]
  res.json({ status: 'ok', message: 'PolAI Backend is up and running!' });[cite: 10]
});

// --- Privacy Policy Analysis Endpoint ---[cite: 10]
app.post('/api/analyze', async (req, res) => {[cite: 10]
  const { url, preferences } = req.body;[cite: 10]

  if (!url) {[cite: 10]
    return res.status(400).json({ error: 'Please provide a valid URL or select an app.' });[cite: 10]
  }

  const userPrefs = preferences || {};[cite: 10]
  const normalizedKey = normalizeUrlKey(url);[cite: 10]
  const cache = loadCache();[cite: 10]

  let parsedData = null;[cite: 10]

  // 1. Check for Cache Hit[cite: 10]
  const matchingCacheKey = Object.keys(cache).find(k =>[cite: 10]
    normalizedKey.includes(k) || k.includes(normalizedKey)[cite: 10]
  );

  if (matchingCacheKey) {[cite: 10]
    console.log(` [CACHE HIT] Returning stored audit for: ${matchingCacheKey}`);[cite: 10]
    parsedData = cache[matchingCacheKey];[cite: 10]
  } else {[cite: 10]
    // 2. Cache Miss -> Run Scraper & Mistral Pipeline[cite: 10]
    try {[cite: 10]
      console.log(` [CACHE MISS] Scraping URL: ${url}`);[cite: 10]
      const pageResponse = await axios.get(url, {[cite: 10]
        headers: {[cite: 10]
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'[cite: 10]
        },
        timeout: 10000[cite: 10]
      });

      const $ = cheerio.load(pageResponse.data);[cite: 10]
      $('script, style, nav, footer, header, iframe').remove();[cite: 10]
      const cleanText = $('body').text().replace(/\s+/g, ' ').trim().slice(0, 14000);[cite: 10]

      if (cleanText.length < 200) {[cite: 10]
        return res.status(400).json({[cite: 10]
          error: 'Unable to extract text from this page. Ensure the link points directly to legal text.'[cite: 10]
        });
      }

      console.log(` Sending ${cleanText.length} characters to Mistral AI...`);[cite: 10]
      const prompt = `[cite: 10]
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
`;[cite: 10]

      const chatResponse = await mistral.chat.complete({[cite: 10]
        model: 'mistral-small-latest',[cite: 10]
        messages: [{ role: 'user', content: prompt }],[cite: 10]
        responseFormat: { type: 'json_object' }[cite: 10]
      });

      parsedData = JSON.parse(chatResponse.choices[0].message.content);[cite: 10]
      saveToCache(normalizedKey, parsedData);[cite: 10]

    } catch (error) {[cite: 10]
      console.error('Error during live scan:', error.message);[cite: 10]
      return res.status(500).json({ error: 'Failed to analyze policy. Ensure the URL is valid.' });[cite: 10]
    }
  }

  const evaluation = calculatePersonalizedScore(parsedData.facts || {}, userPrefs);[cite: 10]

  return res.json({[cite: 10]
    appName: parsedData.appName || 'Unknown App',[cite: 10]
    summary: parsedData.summary || 'No summary available.',[cite: 10]
    privacyScore: evaluation.finalScore,[cite: 10]
    violations: evaluation.violations,[cite: 10]
    rawRedFlags: parsedData.rawRedFlags || [],[cite: 10]
    facts: parsedData.facts || {}[cite: 10]
  });
});

app.listen(PORT, () => {[cite: 10]
  console.log(`PolAI backend running on http://localhost:${PORT}`);[cite: 10]
});
