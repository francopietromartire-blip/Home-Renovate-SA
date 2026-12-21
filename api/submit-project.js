// HomeCraft SA homeowner submissions: server-only Supabase access.
// Required Vercel env: SUPABASE_URL, SUPABASE_SECRET_KEY, TURNSTILE_SECRET_KEY.
const { createHmac } = require('node:crypto');
const clean = (v, max) => typeof v === 'string' && v.trim().length > 0 && v.trim().length <= max ? v.trim() : null;
const timeout = () => AbortSignal.timeout(10000);

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return res.status(405).json({error:'Method not allowed.'}); }
  let hostname;
  try {
    const origin = new URL(req.headers.origin);
    hostname = String(req.headers.host || '').split(':')[0].toLowerCase();
    if (origin.protocol !== 'https:' || origin.host !== req.headers.host) throw new Error('origin');
  } catch { return res.status(403).json({error:'Request origin not allowed.'}); }
  if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json'))
    return res.status(415).json({error:'JSON required.'});
  const body = req.body;
  if (!body || typeof body !== 'object' || Array.isArray(body) || JSON.stringify(body).length > 12000)
    return res.status(400).json({error:'Invalid submission.'});

  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SECRET_KEY;
  const captchaSecret = process.env.TURNSTILE_SECRET_KEY;
  if (!url || !key || !captchaSecret || !/^https:\/\/[^/]+\.supabase\.co\/?$/.test(url))
    return res.status(503).json({error:'Submission service temporarily unavailable.'});
  const base = url.replace(/\/$/, '');
  const supabaseHeaders = {'Content-Type':'application/json', apikey:key, Authorization:`Bearer ${key}`};

  // Trust Vercel's platform-supplied client IP header; never accept an IP from JSON input.
  // Fail closed if it is unavailable, rather than accidentally rate-limiting every visitor together.
  const forwarded = req.headers['x-vercel-forwarded-for'];
  const ip = typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : '';
  if (!ip || ip.length > 64 || !/^[a-fA-F0-9:.]+$/.test(ip)) {
    console.error('Trusted client IP header unavailable');
    return res.status(503).json({error:'Submission security temporarily unavailable.'});
  }
  const clientHash = createHmac('sha256', key).update('homeowner-project:' + ip).digest('hex');
  try {
    const response = await fetch(`${base}/rest/v1/rpc/check_homeowner_submission_limit`, {
      method:'POST', headers:supabaseHeaders,
      body:JSON.stringify({p_client_hash:clientHash}), signal:timeout()
    });
    if (!response.ok) { console.error('Rate limit RPC HTTP', response.status); throw new Error('rate limit RPC failed'); }
    const allowed = await response.json();
    if (allowed !== true) {
      res.setHeader('Retry-After', '60');
      return res.status(429).json({error:'Too many attempts. Please try again in one minute.'});
    }
  } catch (error) {
    console.error('Rate limiting unavailable:', error.name);
    return res.status(503).json({error:'Submission security temporarily unavailable.'});
  }

  const token = typeof body.turnstileToken === 'string' ? body.turnstileToken : '';
  if (!token || token.length > 2048) return res.status(400).json({error:'Please complete security verification.'});
  try {
    const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method:'POST', headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({secret:captchaSecret, response:token}), signal:timeout()
    });
    if (!response.ok) throw new Error('verification unavailable');
    const verdict = await response.json();
    if (!verdict.success || String(verdict.hostname || '').toLowerCase() !== hostname)
      return res.status(403).json({error:'Security verification failed. Please retry.'});
  } catch (error) {
    console.error('CAPTCHA unavailable:', error.name);
    return res.status(503).json({error:'Security verification temporarily unavailable.'});
  }

  if (body.website) return res.status(200).json({ok:true}); // honeypot
  const row = {
    project_title:clean(body.project_title,200),
    trade_category:clean(body.trade_category,150),
    property_type:clean(body.property_type,150),
    project_description:clean(body.project_description,3000),
    budget_range:clean(body.budget_range,150),
    start_timeline:clean(body.start_timeline,150),
    project_location:clean(body.project_location,250),
    homeowner_name:clean(body.homeowner_name,200),
    homeowner_email:clean(body.homeowner_email,254),
    homeowner_phone:clean(body.homeowner_phone,25),
    privacy_consent:body.privacy_consent === true,
    consent_timestamp:new Date().toISOString()
  };
  if (Object.values(row).some(v => v === null) || !row.privacy_consent ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(row.homeowner_email) ||
      !/^[0-9+() -]{10,25}$/.test(row.homeowner_phone))
    return res.status(400).json({error:'Please check required fields and privacy consent.'});
  // Verify an optional signed-in homeowner with Supabase Auth before linking.
  // Never accept homeowner_user_id from the request body or trust the contact email alone.
  const authHeader = req.headers.authorization;
  if (authHeader !== undefined) {
    if (typeof authHeader !== 'string' || !/^Bearer [^\s]+$/.test(authHeader) || authHeader.length > 8192)
      return res.status(401).json({error:'Invalid homeowner session. Please sign in again.'});
    try {
      const userResponse = await fetch(`${base}/auth/v1/user`, {
        headers: {apikey:key, Authorization:authHeader}, signal:timeout()
      });
      if (userResponse.status === 401 || userResponse.status === 403)
        return res.status(401).json({error:'Your sign-in has expired. Please sign in again.'});
      if (!userResponse.ok) throw new Error('Auth service unavailable');
      const user = await userResponse.json();
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(user.id || '')))
        return res.status(401).json({error:'Unable to verify homeowner identity.'});
      if (String(user.email || '').trim().toLowerCase() !== row.homeowner_email.toLowerCase())
        return res.status(400).json({error:'Please use your signed-in email address for this project, or sign out first.'});
      row.homeowner_user_id = user.id;
    } catch (error) {
      console.error('Homeowner verification unavailable:', error.name);
      return res.status(503).json({error:'Homeowner verification temporarily unavailable.'});
    }
  }
  try {
    const response = await fetch(`${base}/rest/v1/homeowner_projects`, {
      method:'POST', headers:{...supabaseHeaders,Prefer:'return=minimal'},
      body:JSON.stringify(row), signal:timeout()
    });
    if (!response.ok) {
      console.error('Project insert HTTP',response.status);
      return res.status(502).json({error:'Project could not be saved. Please try again.'});
    }
    return res.status(201).json({ok:true});
  } catch (error) {
    console.error('Project insertion unavailable:',error.name);
    return res.status(503).json({error:'Project submission temporarily unavailable.'});
  }
};
