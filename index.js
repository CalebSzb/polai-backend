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

// ⚡ 1. Enable trust proxy BEFORE rate limiters or middleware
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
const PolicySchema = new mongoose.Schema({
  query: { type: String, required: true, unique: true },
  url: String,
  analysis: Object,
  createdAt: { type: Date, default: Date.now, expires: '7d' }, // 7 days auto-expire
});

const Policy = mongoose.models.Policy || mongoose.model('Policy', PolicySchema);

// 4. Initialize Gemini AI Client
const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY || '');

// Helper: Ensure string is a full valid URL
function normalizeUrl(input) {
  let str = input.trim().toLowerCase();

  // If already a full URL
  if (str.startsWith('http://') || str.startsWith('https://')) {
    return str;
  }

  // If domain extension present (e.g., spotify.com)
  if (str.includes('.')) {
    return `https://${str}`;
  }

  // Fallback for plain keywords (e.g. "takealot" -> "https://www.takealot.com")
  return `https://www.${str}.com`;
}

// 5. Web Scraper Function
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

// 6. Routes

app.get('/', (req, res) => {
  res.send('PolAI Backend is up and running!');
});

// 🍎 Live iTunes App Search Endpoint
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

// 🤖 Main Privacy Policy Scan & Analysis Endpoint
app.post('/api/analyze', async (req, res) => {
  const { url, query } = req.body;
  const targetQuery = (query || url || '').trim();

  if (!targetQuery) {
    return res.status(400).json({ error: 'Please provide a URL or search query.' });
  }

  try {
    // Check MongoDB Cache First
    const cachedPolicy = await Policy.findOne({ query: targetQuery.toLowerCase() });
    if (cachedPolicy) {
      console.log(`⚡ [DATABASE HIT] Returning stored audit from MongoDB for: ${targetQuery}`);
      return res.json({ source: 'cache', data: cachedPolicy.analysis });
    }

    console.log(`🌐 [DATABASE MISS] Scraping URL: ${targetQuery}`);

    // Perform Live Scrape
    const { text, finalUrl } = await scrapePolicyText(targetQuery);

    console.log(`🤖 Requesting clause analysis from Gemini (${text.length} chars)...`);

    // Call Gemini API using model gemini-2.5-flash
    const model = genAI.getGenerativeModel({
      model: 'gemini-3.5-flash-lite',
      generationConfig: { responseMimeType: 'application/json' },
    });

    const prompt = `
      Analyze the following privacy policy text and provide a JSON response summarizing key privacy concerns, data collection, third-party sharing, user rights, and an overall risk score (1-100).

      Privacy Policy Text:
      ${text}
    `;

    const result = await model.generateContent(prompt);
    const responseText = result.response.text();
    const analysisData = JSON.parse(responseText);

    // Save result to MongoDB Cache
    try {
      await Policy.create({
        query: targetQuery.toLowerCase(),
        url: finalUrl,
        analysis: analysisData,
      });
      console.log(`💾 Saved analysis to MongoDB Atlas for: ${targetQuery}`);
    } catch (dbErr) {
      console.error('Failed to save to database cache:', dbErr.message);
    }

    return res.json({ source: 'live', data: analysisData });

  } catch (error) {
    console.error('Error during live scan:', error.message);
    return res.status(500).json({ error: error.message || 'An error occurred during analysis.' });
  }
});

// 7. Start Server
app.listen(PORT, () => {
  console.log(`PolAI backend running on port ${PORT}`);
});
