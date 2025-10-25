const express = require('express');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const { Pool } = require('pg');
const path = require('path');

const app = express();
const PORT = 3000;

// Database connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL || 'postgresql://xssuser:xsspass@localhost:5432/xss_challenge'
});

// Initialize database
async function initDatabase() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS user_progress (
        id SERIAL PRIMARY KEY,
        session_id VARCHAR(255) UNIQUE NOT NULL,
        current_level INTEGER DEFAULT 1,
        completed_levels INTEGER[] DEFAULT ARRAY[]::INTEGER[],
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);
    console.log('Database initialized successfully');
  } catch (err) {
    console.error('Database initialization error:', err);
  }
}

initDatabase();

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// Session management
app.use((req, res, next) => {
  if (!req.cookies.session_id) {
    const sessionId = 'session_' + Date.now() + '_' + Math.random().toString(36).substr(2, 9);
    res.cookie('session_id', sessionId, { maxAge: 7 * 24 * 60 * 60 * 1000 });
    req.session_id = sessionId;
  } else {
    req.session_id = req.cookies.session_id;
  }
  next();
});

/**
 * Comprehensive WAF Implementation
 */
class XSSFirewall {
  level1(input) {
    return { passed: true, filtered: input, message: 'No filtering applied' };
  }

  level2(input) {
    if (/<script[\s>]/i.test(input)) {
      return { passed: false, filtered: null, message: 'WAF BLOCKED: Script tags detected' };
    }
    return { passed: true, filtered: input, message: 'Passed basic script filter' };
  }

  level3(input) {
    if (/<script[\s>]/i.test(input)) {
      return { passed: false, filtered: null, message: 'WAF BLOCKED: Script tags detected' };
    }
    if (/onerror|onclick/i.test(input)) {
      return { passed: false, filtered: null, message: 'WAF BLOCKED: Dangerous event handlers detected (onerror, onclick)' };
    }
    return { passed: true, filtered: input, message: 'Passed event handler filter' };
  }

  level4(input) {
    const filtered = input.replace(/[<>]/g, '');
    return { passed: true, filtered: filtered, message: 'Angle brackets removed' };
  }

  level5(input) {
    if (/alert|prompt|confirm/i.test(input)) {
      return { passed: false, filtered: null, message: 'WAF BLOCKED: Dangerous functions detected (alert, prompt, confirm)' };
    }
    const filtered = input.replace(/[<>]/g, '');
    return { passed: true, filtered: filtered, message: 'Passed function blacklist' };
  }

  level6(input) {
    if (/&#|\\x|\\u|%3C|%3E|%3c|%3e/i.test(input)) {
      return { passed: false, filtered: null, message: 'WAF BLOCKED: Encoding/obfuscation detected (HTML entities, hex, unicode, URL encoding)' };
    }
    if (/eval|fromCharCode|atob|btoa/i.test(input)) {
      return { passed: false, filtered: null, message: 'WAF BLOCKED: Obfuscation functions detected (eval, fromCharCode, atob, btoa)' };
    }
    if (/alert|prompt|confirm/i.test(input)) {
      return { passed: false, filtered: null, message: 'WAF BLOCKED: Dangerous functions detected' };
    }
    const filtered = input.replace(/[<>]/g, '');
    return { passed: true, filtered: filtered, message: 'Passed encoding detection' };
  }

  level7(input) {
    const patterns = [
      { regex: /<|>/, name: 'angle brackets' },
      { regex: /script/i, name: 'script keyword' },
      { regex: /on\w+=/i, name: 'event handlers' },
      { regex: /javascript:|data:|vbscript:/i, name: 'dangerous protocols' },
      { regex: /alert|prompt|confirm/i, name: 'dialog functions' },
      { regex: /eval|function|constructor/i, name: 'code execution' },
      { regex: /expression|import/i, name: 'dangerous keywords' },
      { regex: /&#|\\x|\\u|%[0-9a-f]{2}/i, name: 'encoding' },
      { regex: /document|window|location/i, name: 'DOM access' },
      { regex: /cookie|storage|fetch|xhr/i, name: 'data access' }
    ];

    for (const pattern of patterns) {
      if (pattern.regex.test(input)) {
        return { passed: false, filtered: null, message: `WAF BLOCKED: Comprehensive security violation - ${pattern.name} detected` };
      }
    }

    const filtered = input.replace(/[^\w\s]/g, '');
    return { passed: true, filtered: filtered, message: 'Passed enterprise-grade filtering (whitelist applied)' };
  }

  filter(level, input) {
    const methodName = `level${level}`;
    if (typeof this[methodName] !== 'function') {
      return { passed: false, filtered: null, message: 'Invalid WAF level' };
    }
    return this[methodName](input);
  }
}

const waf = new XSSFirewall();

// Level configurations (6 levels total)
const levelConfigs = {
  1: {
    title: 'Level 1: No Protection',
    description: 'The simplest XSS vulnerability. Input is directly reflected without any filtering.',
    wafRules: ['None - Direct reflection'],
    hint: 'Try the classic XSS payload: <script>alert(1)</script>',
    vulnerableCode: 'response = userInput;'
  },
  2: {
    title: 'Level 2: Basic Script Filter',
    description: 'Basic filtering blocks the <script> tag.',
    wafRules: ['Block: <script> tag (case-insensitive)'],
    hint: 'The filter only checks for <script> tags. What about other HTML tags with event handlers? Try <img> or <svg>.',
    vulnerableCode: 'if (!input.match(/<script>/i)) { response = input; }'
  },
  3: {
    title: 'Level 3: Event Handler Filter',
    description: 'Enhanced filtering blocks common event handlers.',
    wafRules: ['Block: <script>, onerror, onclick'],
    hint: 'Many event handlers exist in HTML. The filter only blocks a few common ones. Try onload, onmouseover, or other events.',
    vulnerableCode: 'blocked = ["script", "onerror", "onclick"];'
  },
  4: {
    title: 'Level 4: Angle Bracket Removal',
    description: 'All angle brackets are stripped from input.',
    wafRules: ['Remove: < and > characters'],
    hint: 'Without angle brackets, you need to find a context where HTML tags already exist. Look at the input field with your payload in the value attribute. Can you break out?',
    vulnerableCode: 'response = input.replace(/[<>]/g, "");'
  },
  5: {
    title: 'Level 5: Function Name Blacklist',
    description: 'Common JavaScript popup functions are blocked.',
    wafRules: ['Block: alert, prompt, confirm', 'Remove: < and > characters (from Level 4)'],
    hint: 'The goal is to execute alert(1), but the word "alert" is blocked. Can you reference the function without typing its name? Think about window properties, string concatenation, or indirect calls like top[\'ale\'+\'rt\'].',
    vulnerableCode: 'if (input.match(/alert|prompt|confirm/i)) { block(); }'
  },
  6: {
    title: 'Level 6: Encoding Detection',
    description: 'Advanced WAF detects common encoding and obfuscation techniques.',
    wafRules: ['Block: HTML entities, hex encoding, unicode, eval, fromCharCode', 'Block: alert, prompt, confirm', 'Remove: < and >'],
    hint: 'Think about JavaScript contexts and alternative ways to construct or call functions. What about template literals, property access with arrays, or the Function constructor?',
    vulnerableCode: 'if (input.match(/&#|\\\\x|\\\\u|eval|fromCharCode/)) { block(); }'
  }
};

// Routes
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/api/progress', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM user_progress WHERE session_id = $1',
      [req.session_id]
    );
    
    if (result.rows.length === 0) {
      await pool.query(
        'INSERT INTO user_progress (session_id) VALUES ($1)',
        [req.session_id]
      );
      res.json({ currentLevel: 1, completedLevels: [] });
    } else {
      res.json({
        currentLevel: result.rows[0].current_level,
        completedLevels: result.rows[0].completed_levels
      });
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

app.get('/api/level/:level', (req, res) => {
  const level = parseInt(req.params.level);
  if (level < 1 || level > 7) {
    return res.status(400).json({ error: 'Invalid level' });
  }
  res.json(levelConfigs[level]);
});

app.get('/challenge/:level', (req, res) => {
  const level = parseInt(req.params.level);
  const search = req.query.search || '';
  
  console.log(`[Level ${level}] Search param: "${search}" (length: ${search.length})`);
  
  if (level < 1 || level > 7) {
    return res.status(400).send('Invalid level');
  }

  let filtered = '';
  let blocked = false;
  let blockMessage = '';

  if (search && search.length > 0) {
    console.log(`[Level ${level}] Processing search parameter through WAF`);
    const wafResult = waf.filter(level, search);
    
    if (!wafResult.passed) {
      blocked = true;
      blockMessage = wafResult.message;
      filtered = '';
      console.log(`[Level ${level}] WAF BLOCKED: ${blockMessage}`);
    } else {
      filtered = wafResult.filtered;
      console.log(`[Level ${level}] WAF PASSED: "${filtered}"`);
    }
  }

  const config = levelConfigs[level];
  
  // For form input value attribute - always escape to prevent breaking out of attribute
  const attrValue = search
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');

  // For display in code blocks
  const displayedSearch = (level <= 3 && !blocked)
    ? search.replace(/&/g, '&amp;')
    : search.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  // For VULNERABLE reflection - this is where XSS happens
  let vulnerableReflection;
  if (level <= 3) {
    vulnerableReflection = filtered;
  } else if (level >= 4) {
    vulnerableReflection = filtered;
  }

  // For showing filtered result in code blocks
  const displayedFiltered = (level <= 3 && !blocked)
    ? filtered.replace(/&/g, '&amp;')
    : filtered.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  
  // Set security headers for level 7
  if (level === 7) {
    res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'");
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('X-Content-Type-Options', 'nosniff');
  }

  // Helper function to safely encode HTML in config strings
  const encodeHTML = (str) => {
    return str.replace(/&/g, '&amp;')
              .replace(/</g, '&lt;')
              .replace(/>/g, '&gt;')
              .replace(/"/g, '&quot;')
              .replace(/'/g, '&#39;');
  };

  const html = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <script>
    (function() {
      try {
        window.__queuedAlerts = [];
        window.__originalAlert = window.alert.bind(window);
        window.alert = function(msg) {
          window.__queuedAlerts.push(msg);
          if (window.__originalAlert) {
            window.__originalAlert(msg);
          }
        };
      } catch (e) {}
    })();
  </script>
  <title>${encodeHTML(config.title)}</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    
    body {
      font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
      background: #0a0a0a;
      color: #e0e0e0;
      min-height: 100vh;
      padding: 20px;
      position: relative;
      overflow-x: hidden;
    }
    
    body::before {
      content: '';
      position: fixed;
      top: 0;
      left: 0;
      width: 100%;
      height: 100%;
      background: radial-gradient(circle at 50% 50%, rgba(138, 99, 210, 0.1) 0%, transparent 50%),
                  radial-gradient(circle at 80% 20%, rgba(255, 107, 107, 0.05) 0%, transparent 50%);
      pointer-events: none;
      z-index: 0;
    }
    
    .container {
      max-width: 1000px;
      margin: 0 auto;
      position: relative;
      z-index: 1;
    }
    
    .header {
      background: rgba(20, 20, 20, 0.9);
      border-radius: 15px;
      padding: 40px;
      text-align: center;
      margin-bottom: 30px;
      box-shadow: 0 8px 32px rgba(0, 0, 0, 0.5),
                  inset 0 1px 0 rgba(255, 255, 255, 0.05);
      border: 1px solid rgba(138, 99, 210, 0.3);
      backdrop-filter: blur(10px);
    }
    
    .header h1 { 
      font-size: 32px; 
      margin-bottom: 10px;
      background: linear-gradient(135deg, #8a63d2 0%, #ff6b6b 50%, #d4a574 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      background-clip: text;
      font-weight: 700;
      letter-spacing: 1px;
    }
    
    .header p { 
      font-size: 16px; 
      color: #b0b0b0;
      letter-spacing: 0.5px;
    }
    
    .content { 
      background: rgba(20, 20, 20, 0.8);
      border-radius: 15px;
      padding: 35px;
      box-shadow: 0 8px 32px rgba(0, 0, 0, 0.5),
                  inset 0 1px 0 rgba(255, 255, 255, 0.05);
      border: 1px solid rgba(138, 99, 210, 0.2);
      backdrop-filter: blur(10px);
    }
    
    .info-box {
      background: rgba(138, 99, 210, 0.1);
      border-left: 4px solid #8a63d2;
      padding: 20px;
      margin-bottom: 25px;
      border-radius: 8px;
      border: 1px solid rgba(138, 99, 210, 0.3);
    }
    
    .info-box h3 { 
      color: #8a63d2; 
      margin-bottom: 12px;
      font-size: 18px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    
    .info-box p {
      color: #b0b0b0;
      line-height: 1.7;
    }
    
    .waf-rules {
      background: rgba(255, 193, 7, 0.1);
      border-left: 4px solid #ffc107;
      padding: 20px;
      margin-bottom: 25px;
      border-radius: 8px;
      border: 1px solid rgba(255, 193, 7, 0.3);
    }
    
    .waf-rules h3 { 
      color: #ffc107; 
      margin-bottom: 15px;
      font-size: 18px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    
    .waf-rules ul { 
      margin-left: 20px;
      color: #b0b0b0;
    }
    
    .waf-rules li {
      margin-bottom: 8px;
      line-height: 1.6;
    }
    
    .search-form {
      margin: 30px 0;
      padding: 25px;
      background: rgba(30, 30, 30, 0.6);
      border-radius: 12px;
      border: 1px solid rgba(138, 99, 210, 0.2);
    }
    
    .search-form label {
      display: block;
      margin-bottom: 12px;
      font-weight: bold;
      color: #d4a574;
      font-size: 14px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    
    .search-form input {
      width: 100%;
      padding: 14px;
      border: 2px solid rgba(138, 99, 210, 0.3);
      border-radius: 8px;
      font-size: 15px;
      margin-bottom: 15px;
      font-family: 'Courier New', monospace;
      background: rgba(0, 0, 0, 0.5);
      color: #e0e0e0;
      transition: all 0.3s ease;
    }
    
    .search-form input:focus {
      outline: none;
      border-color: #8a63d2;
      box-shadow: 0 0 20px rgba(138, 99, 210, 0.3);
    }
    
    .search-form button {
      background: linear-gradient(135deg, #8a63d2, #ff6b6b);
      color: white;
      border: none;
      padding: 14px 35px;
      border-radius: 8px;
      font-size: 15px;
      font-weight: bold;
      cursor: pointer;
      transition: all 0.3s;
      text-transform: uppercase;
      letter-spacing: 1px;
      box-shadow: 0 4px 15px rgba(138, 99, 210, 0.4);
    }
    
    .search-form button:hover { 
      transform: translateY(-2px);
      box-shadow: 0 6px 25px rgba(138, 99, 210, 0.6);
    }
    
    .result {
      padding: 25px;
      background: ${blocked ? 'rgba(255, 107, 107, 0.1)' : 'rgba(0, 255, 136, 0.1)'};
      border: 1px solid ${blocked ? 'rgba(255, 107, 107, 0.3)' : 'rgba(0, 255, 136, 0.3)'};
      border-radius: 12px;
      margin-top: 25px;
      border-left: 4px solid ${blocked ? '#ff6b6b' : '#00ff88'};
    }
    
    .result h3 {
      color: ${blocked ? '#ff6b6b' : '#00ff88'};
      margin-bottom: 15px;
      font-size: 20px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    
    .result-content {
      font-family: 'Courier New', monospace;
      background: rgba(0, 0, 0, 0.5);
      padding: 18px;
      border-radius: 8px;
      word-break: break-all;
      color: #e0e0e0;
      border: 1px solid rgba(138, 99, 210, 0.2);
    }
    
    .back-button {
      display: inline-block;
      margin-top: 25px;
      padding: 12px 28px;
      background: rgba(108, 117, 125, 0.8);
      color: white;
      text-decoration: none;
      border-radius: 8px;
      transition: all 0.3s;
      font-weight: bold;
      text-transform: uppercase;
      font-size: 13px;
      letter-spacing: 1px;
      border: 1px solid rgba(108, 117, 125, 0.5);
    }
    
    .back-button:hover { 
      background: rgba(90, 98, 104, 0.9);
      transform: translateY(-2px);
      box-shadow: 0 4px 15px rgba(108, 117, 125, 0.4);
    }
    
    .hint-box {
      background: rgba(212, 165, 116, 0.1);
      border-left: 4px solid #d4a574;
      padding: 20px;
      margin: 25px 0;
      border-radius: 8px;
      border: 1px solid rgba(212, 165, 116, 0.3);
    }
    
    .hint-box h3 { 
      color: #d4a574; 
      margin-bottom: 12px;
      font-size: 18px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    
    .hint-box p {
      color: #b0b0b0;
      line-height: 1.7;
    }
    
    .vulnerable-zone {
      background: rgba(255, 193, 7, 0.1);
      border-left: 4px solid #ffc107;
      padding: 18px;
      border-radius: 8px;
      margin-bottom: 20px;
      border: 1px solid rgba(255, 193, 7, 0.3);
    }
    
    .vulnerable-zone strong {
      color: #ffc107;
      font-size: 15px;
      text-transform: uppercase;
      letter-spacing: 1px;
    }
    
    .vulnerable-zone p {
      color: #b0b0b0;
      margin-top: 8px;
      font-size: 14px;
    }
    
    details {
      background: rgba(0, 0, 0, 0.3);
      border: 1px solid rgba(138, 99, 210, 0.2);
      border-radius: 8px;
      padding: 15px;
      margin-top: 15px;
    }
    
    summary {
      cursor: pointer;
      color: #8a63d2;
      font-weight: bold;
      text-transform: uppercase;
      font-size: 13px;
      letter-spacing: 1px;
    }
    
    pre {
      background: rgba(0, 0, 0, 0.5);
      padding: 15px;
      border-radius: 8px;
      margin-top: 10px;
      overflow-x: auto;
      font-size: 13px;
      color: #e0e0e0;
      border: 1px solid rgba(138, 99, 210, 0.2);
    }
    
    code {
      background: rgba(138, 99, 210, 0.2);
      padding: 3px 8px;
      border-radius: 4px;
      font-family: 'Courier New', monospace;
      color: #8a63d2;
      border: 1px solid rgba(138, 99, 210, 0.3);
    }
    
    small {
      color: #888;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>${encodeHTML(config.title)}</h1>
      <p>${encodeHTML(config.description)}</p>
    </div>
    
    <div class="progress-bar-wrapper" style="background:rgba(20,20,20,0.8); border-radius:15px; padding:20px; margin-bottom:30px; box-shadow:0 8px 32px rgba(0,0,0,0.5), inset 0 1px 0 rgba(255,255,255,0.05); border:1px solid rgba(138,99,210,0.2); backdrop-filter:blur(10px);">
      <h3 style="margin-bottom:12px; color:#d4a574; font-size:14px; text-transform:uppercase; letter-spacing:2px;">Your Progress</h3>
      <div class="progress-track" style="background:rgba(0,0,0,0.5); height:30px; border-radius:15px; overflow:hidden; position:relative; border:1px solid rgba(138,99,210,0.3);">
        <div class="progress-fill" style="background:linear-gradient(90deg,#8a63d2 0%,#ff6b6b 50%,#d4a574 100%); height:100%; border-radius:15px; transition:width 0.8s ease; display:flex; align-items:center; justify-content:center; color:white; font-weight:bold; font-size:13px; box-shadow:0 0 20px rgba(138,99,210,0.5); width:${Math.round((level / 7) * 100)}%;">
          Level ${level} / 7
        </div>
      </div>
    </div>
    
    <div class="content">
      <div class="waf-rules">
        <h3>🛡️ Active WAF Rules</h3>
        <ul>
          ${config.wafRules.map(rule => `<li>${encodeHTML(rule)}</li>`).join('')}
        </ul>
      </div>

      <div class="info-box">
        <h3>📋 Challenge Objective</h3>
        <p>Craft a payload that executes <code>alert(1)</code> in the browser. Your input will be reflected in the page below.</p>
      </div>

      <div class="search-form">
        <form method="GET" action="/challenge/${level}">
          <label for="search">Enter Your Payload:</label>
          <input type="text" id="search" name="search" placeholder="Enter your XSS payload here..." value="${attrValue}" autocomplete="off" tabindex="-1" />
          <button type="submit">Test Payload</button>
        </form>
        ${search ? `
          <div style="margin-top:15px; padding:12px; background:rgba(0,0,0,0.3); border-radius:8px; border:1px solid rgba(138,99,210,0.2);">
            <small style="color:#888;">Current payload: <code style="background:rgba(138,99,210,0.2); padding:3px 8px; border-radius:4px; color:#8a63d2;">${displayedSearch}</code></small>
          </div>
        ` : ''}
      </div>

      ${search && search.length > 0 ? (blocked ? `
        <div class="result">
          <h3>❌ Blocked by WAF</h3>
          <div class="result-content">${encodeHTML(blockMessage)}</div>
          <p style="margin-top:18px; color:#ff6b6b; font-size:14px; line-height:1.6;">
            <strong>⚠️ Your payload was blocked and NOT reflected in the page.</strong> The WAF detected malicious patterns and prevented the injection.
          </p>
        </div>
      ` : `
        <div class="result">
          <h3>✅ Payload Accepted by WAF</h3>
          <p style="margin-bottom: 15px; color:#b0b0b0;">Your input passed the WAF filters. Here's how it's reflected:</p>
          
          <div class="vulnerable-zone">
            <strong>⚠️ VULNERABLE REFLECTION ZONE</strong>
            <p>This is where your payload is reflected:</p>
          </div>
          
          <div class="result-content" style="border:2px dashed #ff6b6b;">
            <div style="padding:12px; background:rgba(255,107,107,0.1); border-bottom:1px solid #ff6b6b; font-weight:bold; color:#ff6b6b; text-transform:uppercase; letter-spacing:1px; font-size:13px;">
              🎯 INJECTION POINT:
            </div>
            <div style="padding:18px;">
              Search results for: ${vulnerableReflection}
            </div>
          </div>
          
          ${level >= 4 ? `
          <div style="margin-top:20px; padding:20px; background:rgba(0,0,0,0.3); border:2px dashed #ff6b6b; border-radius:12px;">
            <p style="margin-bottom:12px; color:#ff6b6b; font-weight:bold; text-transform:uppercase; letter-spacing:1px; font-size:14px;">🎯 ATTRIBUTE Context (Level ${level}):</p>
            <p style="margin-bottom:12px; color:#b0b0b0; font-size:14px;">Your payload is also inside this input's value attribute:</p>
            <input type="text" value="${filtered}" style="width:100%; padding:12px; border:2px solid rgba(138,99,210,0.3); border-radius:8px; background:rgba(0,0,0,0.5); color:#e0e0e0; font-family:'Courier New',monospace;" readonly>
            <details style="margin-top:15px;">
              <summary style="cursor:pointer; color:#8a63d2;">View HTML Source</summary>
              <pre style="background:rgba(0,0,0,0.5); padding:15px; border-radius:8px; margin-top:12px; overflow-x:auto;"><code>&lt;input type="text" value="${displayedFiltered}" /&gt;</code></pre>
            </details>
          </div>
          ` : ''}
          
          <details style="margin-top:20px; border:1px solid rgba(138,99,210,0.2); border-radius:8px; padding:15px; background:rgba(0,0,0,0.3);">
            <summary style="cursor:pointer; color:#8a63d2; font-weight:bold;">🔍 View Filtered Output</summary>
            <pre style="background:rgba(0,0,0,0.5); padding:18px; border-radius:8px; margin-top:12px; overflow-x:auto; font-size:13px;"><code>Original input: ${displayedSearch}
After WAF: ${displayedFiltered}</code></pre>
          </details>
        </div>
      `) : `
        <div class="info-box" style="background:rgba(33,150,243,0.1); border-left:4px solid #2196f3; border-color:rgba(33,150,243,0.3);">
          <h3 style="color:#2196f3;">👆 Ready to Start</h3>
          <p style="color:#b0b0b0;">Enter your XSS payload in the form above and click "Test Payload".</p>
        </div>
      `}

      <div class="hint-box">
        <h3>💡 Hint</h3>
        <p>${encodeHTML(config.hint)}</p>
      </div>

      <a href="/" class="back-button">← Back to Level Selection</a>
    </div>
  </div>

  <script>
    (function(){
      const originalAlert = window.__originalAlert || window.alert;
      let successTriggered = false;

      function showSuccessAndAdvance() {
        if (successTriggered) return;
        successTriggered = true;
        
        try {
          originalAlert('🎉 SUCCESS! Level ${level} completed!');
        } catch(e){}

        fetch('/api/complete/${level}', { method: 'POST' })
          .then(() => {
            const overlay = document.createElement('div');
            overlay.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.85);display:flex;align-items:center;justify-content:center;z-index:9999;backdrop-filter:blur(10px);';

            const box = document.createElement('div');
            box.style.cssText = 'background:rgba(20,20,20,0.95);padding:40px;border-radius:15px;max-width:450px;text-align:center;box-shadow:0 20px 60px rgba(0,0,0,0.8);border:2px solid rgba(138,99,210,0.5);';

            const title = document.createElement('h2');
            title.textContent = 'Level ${level} Completed! 🎉';
            title.style.cssText = 'margin-bottom:15px;background:linear-gradient(135deg,#8a63d2,#ff6b6b,#d4a574);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;font-size:28px;font-weight:700;';

            const desc = document.createElement('p');
            desc.textContent = ${level} < 7 ? 'Next level unlocked!' : 'You completed all levels! 🏆';
            desc.style.cssText = 'margin-bottom:25px;color:#b0b0b0;font-size:16px;';

            const btn = document.createElement('button');
            btn.textContent = ${level} < 7 ? 'Next Level →' : 'Back Home';
            btn.style.cssText = 'padding:14px 32px;border:none;background:linear-gradient(135deg,#8a63d2,#ff6b6b);color:white;border-radius:8px;cursor:pointer;font-weight:bold;font-size:15px;text-transform:uppercase;letter-spacing:1px;box-shadow:0 4px 15px rgba(138,99,210,0.4);transition:all 0.3s;';
            btn.onmouseover = () => btn.style.transform = 'translateY(-2px)';
            btn.onmouseout = () => btn.style.transform = 'translateY(0)';
            btn.onclick = () => window.location.href = ${level} < 7 ? '/challenge/${level + 1}' : '/';

            box.appendChild(title);
            box.appendChild(desc);
            box.appendChild(btn);
            overlay.appendChild(box);
            document.body.appendChild(overlay);

            setTimeout(() => {
              window.location.href = ${level} < 7 ? '/challenge/${level + 1}' : '/';
            }, 2500);
          })
          .catch(() => {
            setTimeout(() => {
              window.location.href = ${level} < 7 ? '/challenge/${level + 1}' : '/';
            }, 2000);
          });
      }

      let alertCount = 0;
      const MAX_ALERTS = 3;
      
      window.alert = function(msg) {
        alertCount++;
        
        if (alertCount <= MAX_ALERTS) {
          try { 
            originalAlert(msg); 
          } catch(e){}
        }
        
        if ((msg === 1 || msg === '1') && !successTriggered) {
          setTimeout(showSuccessAndAdvance, 100);
        }
        
        if (alertCount === MAX_ALERTS) {
          console.warn('Alert spam detected - blocking further alerts');
        }
      };

      try {
        if (Array.isArray(window.__queuedAlerts)) {
          window.__queuedAlerts.forEach(function(q){
            if ((q === 1 || q === '1') && !successTriggered) {
              setTimeout(showSuccessAndAdvance, 100);
            }
          });
          window.__queuedAlerts = [];
        }
      } catch(e){}
    })();
  </script>
</body>
</html>
  `;

  res.send(html);
});

app.post('/api/complete/:level', async (req, res) => {
  const level = parseInt(req.params.level);
  
  try {
    await pool.query(
      `INSERT INTO user_progress (session_id, current_level, completed_levels)
       VALUES ($1, 1, ARRAY[]::INTEGER[])
       ON CONFLICT (session_id) DO NOTHING`,
      [req.session_id]
    );

    const result = await pool.query(
      'SELECT completed_levels FROM user_progress WHERE session_id = $1',
      [req.session_id]
    );

    const completed = (result.rows[0] && result.rows[0].completed_levels) ? result.rows[0].completed_levels : [];
    if (!completed.includes(level)) {
      completed.push(level);
      completed.sort((a, b) => a - b);
      const nextLevel = Math.max(...completed) + 1;
      await pool.query(
        'UPDATE user_progress SET completed_levels = $1, current_level = $2, updated_at = CURRENT_TIMESTAMP WHERE session_id = $3',
        [completed, nextLevel, req.session_id]
      );
    }

    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Database error' });
  }
});

app.listen(PORT, () => {
  console.log(`XSS Challenge Platform running on http://localhost:${PORT}`);
});