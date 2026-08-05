require('dotenv').config();
const express = require('express');
const cors = require('cors');
const axios = require('axios');
const cheerio = require('cheerio');
const rateLimit = require('express-rate-limit');
const mongoose = require('mongoose');
const { GoogleGenerativeAI } = require('@google/generative-ai');

const app = express();
const PORT = process.env.PORT || 3000;

app.set('trust proxy', 1);

app.use(cors());
app.use(express.json());

// --- 1. Connect to MongoDB Atlas ---
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('✅ Connected to MongoDB Atlas Cloud Database'))
  .catch((err) => console.error('❌ MongoDB Connection Error:', err.message));

// Schema for cached privacy policy audits
const PolicySchema = new mongoose.Schema({
  urlKey: { type: String, required: true, unique: true, index: true },
  appName: String,
  summary: String,
  facts: Object,
  rawRedFlags: [String],
  createdAt: { type: Date, default: Date.now }
});

const Policy = mongoose.model('Policy', PolicySchema);

// --- 2. Initialize Gemini API ---
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);

// --- 3. Rate Limiter (Gemini Quota Protection) ---
const analyzeLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'Rate limit exceeded. Please wait a minute before analyzing another policy.'
  }
});

function normalizeUrlKey(url) {
  return url
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/$/, '');
}

// Helper: Formats user inputs (e.g. "discord" -> "https://www.discord.com/privacy")
function resolveToValidUrl(inputUrl) {
  let cleaned = inputUrl.trim();
  if (!cleaned.startsWith('http://') && !cleaned.startsWith('https://')) {
    if (cleaned.includes('.')) {
      cleaned = 'https://' + cleaned;
    } else {
      cleaned = `https://www.${cleaned}.com/privacy`;
    }
  }
  return cleaned;
}

// Helper: Web Scraper with Fallback
async function scrapePolicyText(targetUrl, originalQuery) {
  const headers = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
  };

  try {
    const pageResponse = await axios.get(targetUrl, { headers, timeout: 10000 });
    const $ = cheerio.load(pageResponse.data);
    $('script, style, nav, footer, header, iframe').remove();
    const text = $('body').text().replace(/\s+/g, ' ').trim().slice(0, 30000);

    if (text.length >= 200) return { text, finalUrl: targetUrl };
  } catch (err) {
    console.warn(`Primary scrape failed for ${targetUrl}, trying fallback...`);
  }

  // Fallback: If direct /privacy link failed on a single word search, try main domain
  if (!originalQuery.includes('.')) {
    const fallbackUrl = `https://www.${originalQuery}.com`;
    const pageResponse = await axios.get(fallbackUrl, { headers, timeout: 10000 });
    const $ = cheerio.load(pageResponse.data);
    $('script, style, nav, footer, header, iframe').remove();
    const text = $('body').text().replace(/\s+/g, ' ').trim().slice(0, 30000);
    if (text.length >= 200) return { text, finalUrl: fallbackUrl };
  }

  throw new Error('Unable to extract sufficient policy text from this link.');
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

// Health Check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'PolAI Backend is up and running!' });
});

// --- NEW: App Store Search Dropdown Endpoint ---
app.get('/api/search', async (req, res) => {
  const query = req.query.q;
  if (!query || query.trim().length < 2) {
    return res.json([]);
  }

  try {
    const iTunesUrl = `https://itunes.apple.com/search?term=${encodeURIComponent(query)}&entity=software&limit=5`;
    const response = await axios.get(iTunesUrl, { timeout: 5000 });

    const results = (response.data.results || []).map((appItem) => ({
      id: appItem.trackId,
      name: appItem.trackName,
      developer: appItem.artistName,
      icon: appItem.artworkUrl60 || appItem.artworkUrl100,
      privacyUrl: appItem.sellerUrl || appItem.trackViewUrl || `https://www.${appItem.trackName.toLowerCase().replace(/[^a-z0-0]/g, '')}.com/privacy`
    }));

    return res.json(results);
  } catch (err) {
    console.error('App store search error:', err.message);
    return res.status(500).json({ error: 'Failed to fetch search suggestions.' });
  }
});

// --- Privacy Policy Analysis Endpoint ---
app.post('/api/analyze', analyzeLimiter, async (req, res) => {
  const { url, preferences } = req.body;

  if (!url || !url.trim()) {
    return res.status(400).json({ error: 'Please provide a valid URL or search term.' });
  }

  const rawInput = url.trim();
  const formattedUrl = resolveToValidUrl(rawInput);
  const normalizedKey = normalizeUrlKey(formattedUrl);
  const userPrefs = preferences || {};

  let parsedData = null;

  try {
    // 1. Check MongoDB Atlas Cache
    const cachedRecord = await Policy.findOne({ urlKey: normalizedKey });

    if (cachedRecord) {
      console.log(`⚡ [DATABASE HIT] Returning stored audit from MongoDB for: ${normalizedKey}`);
      parsedData = cachedRecord;
    } else {
      // 2. Database Miss -> Scrape Page & Query Gemini
      console.log(`🌐 [DATABASE MISS] Scraping URL: ${formattedUrl}`);

      const { text: cleanText } = await scrapePolicyText(formattedUrl, rawInput);

      console.log(`🤖 Requesting clause analysis from Gemini (${cleanText.length} chars)...`);

      const model = genAI.getGenerativeModel({
        model: "gemini-3.5-flash-lite",
        generationConfig: { responseMimeType: "application/json" }
      });

      const prompt = `
You are an objective legal privacy compliance auditor. Analyze the following privacy policy text and extract key factual clauses into JSON format.

Return ONLY a valid JSON object matching this exact structure:
{
  "appName": "Extracted App or Service Name",
  "summary": "Brief 2-sentence summary of overall privacy behavior and data practices.",
  "facts": {
    "sellsOrSharesData": boolean (true if data is sold or shared with 3rd-party advertisers/brokers),
    "tracksLocation": boolean (true if collecting GPS, precise location, or IP location),
    "usesDataForAiTraining": boolean (true if user content/inputs are used to train AI models),
    "readsClipboard": boolean (true if accessing clipboard or local device sensors),
    "collectsBiometrics": boolean (true if collecting faceprints, voiceprints, or biometric scans),
    "usesAdIdentifiers": boolean (true if tracking via IDFA, AAID, or advertising IDs),
    "syncsContacts": boolean (true if scanning or uploading phone/social contact lists),
    "retainsDataIndefinitely": boolean (true if data is stored indefinitely or post-account deletion)
  },
  "rawRedFlags": [
    "List 3 to 6 explicit quotes or clauses concerning user privacy extracted directly from text"
  ]
}

PRIVACY POLICY TEXT:
${cleanText}
`;

      const result = await model.generateContent(prompt);
      parsedData = JSON.parse(result.response.text());

      // Save to MongoDB Atlas
      await Policy.create({
        urlKey: normalizedKey,
        appName: parsedData.appName || rawInput,
        summary: parsedData.summary,
        facts: parsedData.facts,
        rawRedFlags: parsedData.rawRedFlags
      });

      console.log(`💾 Saved analysis to MongoDB Atlas for: ${normalizedKey}`);
    }

    const evaluation = calculatePersonalizedScore(parsedData.facts || {}, userPrefs);

    return res.json({
      appName: parsedData.appName || rawInput,
      summary: parsedData.summary || 'No summary available.',
      privacyScore: evaluation.finalScore,
      violations: evaluation.violations,
      rawRedFlags: parsedData.rawRedFlags || [],
      facts: parsedData.facts || {}
    });

  } catch (error) {
    console.error('Error during live scan:', error.message);
    return res.status(500).json({ error: 'Failed to analyze policy. Ensure the URL is valid or select an app from the search suggestions.' });
  }
});

app.listen(PORT, () => {
  console.log(`PolAI backend running on port ${PORT}`);
});
