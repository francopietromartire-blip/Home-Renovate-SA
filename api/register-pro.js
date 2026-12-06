// HomeCraft SA: server-only registration endpoint. Do not expose SUPABASE_SECRET_KEY.
const TRADES = new Set(['General Handyman','Building & Renovations','Plumbing & Geysers','Electrical & Solar','Painting & Waterproofing','Carpentry & Cupboards','Security & Gate Motors','Garden & Pool']);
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
  // Honeypot is not a replacement for CAPTCHA/rate limiting.
  if (b.website) return res.status(200).json({ok:true});
  const full_name=text(b.fullName), business_name=text(b.businessName), email=text(b.email,254), mobile_number=text(b.phone,25);
  const primary_trade=text(b.trade), province=text(b.province), city_suburb=text(b.city), services_description=text(b.services,1000);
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
  const url=process.env.SUPABASE_URL;
  const key=process.env.SUPABASE_SECRET_KEY;
  if (!url || !key || !/^https:\/\/[^/]+\.supabase\.co\/?$/.test(url)) {
    console.error('Supabase environment variables missing or invalid.');
    return res.status(503).json({error:'Registration is temporarily unavailable.'});
  }
  const row={full_name,business_name,email,mobile_number,primary_trade,years_experience,province,city_suburb,
    cipc_registration_number,nhbrc_registration_number,pirb_registration_number,electrical_registration_number,
    public_liability_insurance,services_description,information_confirmed:true};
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
