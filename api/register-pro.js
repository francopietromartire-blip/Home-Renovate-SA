// HomeCraft SA: server-only registration endpoint. Do not expose SUPABASE_SECRET_KEY.
const TRADES = new Set(['General Handyman','Building & Renovations','Plumbing & Geysers','Electrical & Solar','Painting & Waterproofing','Carpentry & Cupboards','Security & Gate Motors','Garden & Pool']);
const PROFESSIONAL_TYPES = new Set(['General Contractor','Handyman / Trade Specialist']);
const PROVINCES = new Set(['Gauteng','Western Cape','KwaZulu-Natal','Eastern Cape','Free State','Limpopo','Mpumalanga','North West','Northern Cape']);
const text = (v, max = 200) => typeof v === 'string' && v.trim().length <= max ? v.trim() : null;
const optional = (v, max = 150) => { const s = text(v ?? '', max); return s === '' ? null : s; };

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return res.status(405).json({error:'Method not allowed.'}); }
  const origin = req.headers.origin;
  // Browser submissions must come from the same deployed website.
  if (!origin || !req.headers.host || (() => { try { return new URL(origin).host !== req.headers.host || new URL(origin).protocol !== 'https:'; } catch { return true; } })()) {
    return res.status(403).json({error:'Request origin not allowed.'});
  }
  if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) return res.status(415).json({error:'JSON required.'});
  const b = req.body;
  if (!b || typeof b !== 'object' || Array.isArray(b) || JSON.stringify(b).length > 12000) return res.status(400).json({error:'Invalid application.'});
  // Verify Cloudflare Turnstile server-side. Fail closed when unconfigured.
  const turnstileSecret = process.env.TURNSTILE_SECRET_KEY;
  const turnstileToken = typeof b.turnstileToken === 'string' ? b.turnstileToken : '';
  if (!turnstileSecret) {
    console.error('TURNSTILE_SECRET_KEY not configured.');
    return res.status(503).json({error:'Security verification is temporarily unavailable.'});
  }
  if (!turnstileToken || turnstileToken.length > 2048) {
    return res.status(400).json({error:'Please complete the security verification.'});
  }
  try {
    const verify = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: {'Content-Type':'application/x-www-form-urlencoded'},
      body: new URLSearchParams({secret:turnstileSecret,response:turnstileToken}),
      signal: AbortSignal.timeout(8000)
    });
    if (!verify.ok) throw new Error('Verification service error');
    const verdict = await verify.json();
    const expectedHost = req.headers.host.split(':')[0].toLowerCase();
    if (!verdict.success || !verdict.hostname || verdict.hostname.toLowerCase() !== expectedHost) {
      return res.status(403).json({error:'Security verification failed or expired. Please try again.'});
    }
  } catch (error) {
    console.error('Turnstile validation unavailable:', error.name);
    return res.status(503).json({error:'Security verification is temporarily unavailable. Please try again.'});
  }
  // Honeypot is not a replacement for CAPTCHA/rate limiting.
  if (b.website) return res.status(200).json({ok:true});
  const full_name=text(b.fullName), business_name=text(b.businessName), email=text(b.email,254), mobile_number=text(b.phone,25);
  const primary_trade=text(b.trade), province=text(b.province), city_suburb=text(b.city), services_description=text(b.services,1000);
    const professional_type = b.professionalType === undefined || b.professionalType === '' ? null : text(b.professionalType, 40);
    if (professional_type !== null && !PROFESSIONAL_TYPES.has(professional_type)) return res.status(400).json({error:'Invalid professional type.'});
  const years_experience=Number(b.experience);
  if (![full_name,business_name,email,mobile_number,primary_trade,province,city_suburb,services_description].every(v => v && v.length > 0)
    || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    || !/^[0-9+() -]{10,20}$/.test(mobile_number)
    || !TRADES.has(primary_trade) || !PROVINCES.has(province)
    || !Number.isInteger(years_experience) || years_experience < 0 || years_experience > 60
    || b.consent !== 'on') return res.status(400).json({error:'Please check the required registration fields and consent.'});
  const cipc_registration_number=optional(b.cipcNumber);
  const nhbrc_registration_number=optional(b.nhbrcNumber);
  const pirb_registration_number=optional(b.pirbNumber);
  const electrical_registration_number=optional(b.electricalNumber);
  const public_liability_insurance=optional(b.insured,10);
  if ([cipc_registration_number,nhbrc_registration_number,pirb_registration_number,electrical_registration_number,public_liability_insurance].includes(undefined)
      || ![null,'Yes','No'].includes(public_liability_insurance)) return res.status(400).json({error:'Invalid optional field.'});
  // Optional pricing selection. Validate on the server; never trust browser-only checks.
  const allowedPricing = new Set(['hourly_rate','fixed_project_quote','callout_fee','quote_on_request']);
  const pricing_method = b.pricingMethod === undefined || b.pricingMethod === '' ? null : text(b.pricingMethod, 30);
  if (pricing_method !== null && !allowedPricing.has(pricing_method))
    return res.status(400).json({error:'Invalid pricing method.'});
  function parseAmount(value) {
    if (value === undefined || value === null || value === '') return null;
    if (typeof value !== 'string' && typeof value !== 'number') return NaN;
    const str = String(value).trim();
    if (!/^(?:\d{1,8})(?:\.\d{1,2})?$/.test(str)) return NaN;
    const amount = Number(str);
    return amount > 0 && amount <= 99999999.99 ? amount : NaN;
  }
  const hourly_rate = pricing_method === 'hourly_rate' ? parseAmount(b.hourlyRate) : null;
  const callout_fee = pricing_method === 'callout_fee' ? parseAmount(b.calloutFee) : null;
  if (!Number.isFinite(hourly_rate) && hourly_rate !== null || !Number.isFinite(callout_fee) && callout_fee !== null)
    return res.status(400).json({error:'Enter a valid positive Rand amount with up to two decimals.'});
  const url=process.env.SUPABASE_URL;
  const key=process.env.SUPABASE_SECRET_KEY;
  if (!url || !key || !/^https:\/\/[^/]+\.supabase\.co\/?$/.test(url)) {
    console.error('Supabase environment variables missing or invalid.');
    return res.status(503).json({error:'Registration is temporarily unavailable.'});
  }
  const row={full_name,business_name,email,mobile_number,primary_trade,professional_type,years_experience,province,city_suburb,
    cipc_registration_number,nhbrc_registration_number,pirb_registration_number,electrical_registration_number,
    public_liability_insurance,services_description,information_confirmed:true,
    pricing_method,hourly_rate,callout_fee};
  // Status, UUID, and timestamps are assigned by PostgreSQL defaults, not by the applicant.
  try {
    const response=await fetch(`${url.replace(/\/$/,'')}/rest/v1/sa_pros`, {
      method:'POST', headers:{'Content-Type':'application/json','apikey':key,'Authorization':`Bearer ${key}`,'Prefer':'return=minimal'},
      body:JSON.stringify(row), signal:AbortSignal.timeout(10000)
    });
    if (!response.ok) { console.error('Supabase insert failed, HTTP',response.status); return res.status(502).json({error:'Application could not be saved. Please try again.'}); }
    return res.status(201).json({ok:true});
  } catch (error) {
    console.error('Registration service unavailable:',error.name);
    return res.status(503).json({error:'Registration is temporarily unavailable. Please try again.'});
  }
};
