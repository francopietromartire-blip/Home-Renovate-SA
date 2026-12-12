// HomeCraft SA: server-only homeowner project submission endpoint.
// Configure SUPABASE_URL, SUPABASE_SECRET_KEY and TURNSTILE_SECRET_KEY in Vercel.
const text = (value, max) => typeof value === 'string' && value.trim().length <= max ? value.trim() : null;
const required = (value, max) => { const s = text(value, max); return s && s.length ? s : null; };
module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return res.status(405).json({error:'Method not allowed.'}); }
  const origin = req.headers.origin;
  let allowed = false;
  try { allowed = Boolean(origin && req.headers.host && new URL(origin).protocol === 'https:' && new URL(origin).host === req.headers.host); } catch {}
  if (!allowed) return res.status(403).json({error:'Request origin not allowed.'});
  if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) return res.status(415).json({error:'JSON required.'});
  const b = req.body;
  if (!b || typeof b !== 'object' || Array.isArray(b) || JSON.stringify(b).length > 12000) return res.status(400).json({error:'Invalid project submission.'});
  const secret = process.env.TURNSTILE_SECRET_KEY;
  const token = typeof b.turnstileToken === 'string' ? b.turnstileToken : '';
  if (!secret) return res.status(503).json({error:'Security verification is temporarily unavailable.'});
  if (!token || token.length > 2048) return res.status(400).json({error:'Please complete the security verification.'});
  try {
    const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({secret, response:token}), signal:AbortSignal.timeout(8000)
    });
    if (!response.ok) throw new Error('Verification service error');
    const verdict = await response.json();
    if (!verdict.success || String(verdict.hostname || '').toLowerCase() !== req.headers.host.split(':')[0].toLowerCase()) {
      return res.status(403).json({error:'Security verification failed or expired. Please try again.'});
    }
  } catch (error) {
    console.error('Turnstile validation unavailable:', error.name);
    return res.status(503).json({error:'Security verification is temporarily unavailable.'});
  }
  // Honeypot: must be backed by rate limiting configured separately.
  if (b.website) return res.status(200).json({ok:true});
  const row = {
    project_title: required(b.project_title, 200),
    trade_category: required(b.trade_category, 150),
    property_type: required(b.property_type, 150),
    project_description: required(b.project_description, 3000),
    budget_range: required(b.budget_range, 150),
    start_timeline: required(b.start_timeline, 150),
    project_location: required(b.project_location, 250),
    homeowner_name: required(b.homeowner_name, 200),
    homeowner_email: required(b.homeowner_email, 254),
    homeowner_phone: required(b.homeowner_phone, 25),
    privacy_consent: b.privacy_consent === true,
    consent_timestamp: new Date().toISOString()
  };
  if (Object.entries(row).some(([key,value]) => key !== 'privacy_consent' && key !== 'consent_timestamp' && !value) ||
      !row.privacy_consent || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(row.homeowner_email) ||
      !/^[0-9+() -]{10,25}$/.test(row.homeowner_phone)) {
    return res.status(400).json({error:'Please check the required project fields and privacy consent.'});
  }
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SECRET_KEY;
  if (!url || !key || !/^https:\/\/[^/]+\.supabase\.co\/?$/.test(url)) {
    return res.status(503).json({error:'Project submission is temporarily unavailable.'});
  }
  try {
    const response = await fetch(`${url.replace(/\/$/,'')}/rest/v1/homeowner_projects`, {
      method:'POST',
      headers:{'Content-Type':'application/json','apikey':key,'Authorization':`Bearer ${key}`,'Prefer':'return=minimal'},
      body:JSON.stringify(row), signal:AbortSignal.timeout(10000)
    });
    if (!response.ok) {
      console.error('Project insert failed, HTTP', response.status);
      return res.status(502).json({error:'Project could not be saved. Please try again.'});
    }
    return res.status(201).json({ok:true});
  } catch (error) {
    console.error('Project submission unavailable:', error.name);
    return res.status(503).json({error:'Project submission is temporarily unavailable.'});
  }
};
