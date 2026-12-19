// Public, read-only directory. Do not expose contact details or compliance numbers.
module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).json({error:'Method not allowed.'});
  }
  const base = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SECRET_KEY;
  if (!base || !key) return res.status(503).json({error:'Directory temporarily unavailable.'});
  try {
    const fields = 'id,full_name,business_name,primary_trade,professional_type,years_experience,province,city_suburb,services_description,pricing_method,hourly_rate,callout_fee';
    const url = `${base.replace(/\/$/,'')}/rest/v1/sa_pros?select=${fields}&application_status=eq.approved&order=created_at.desc&limit=100`;
    const response = await fetch(url, {
      headers:{'apikey':key,'Authorization':`Bearer ${key}`},
      signal:AbortSignal.timeout(10000)
    });
    if (!response.ok) {
      console.error('Approved directory query failed:',response.status);
      return res.status(502).json({error:'Directory temporarily unavailable.'});
    }
    const rows = await response.json();
    // Explicit allowlist, never return the underlying database row wholesale.
    const pros = rows.map(p=>({
      id:p.id,full_name:p.full_name,business_name:p.business_name,
      primary_trade:p.primary_trade,professional_type:p.professional_type,years_experience:p.years_experience,
      province:p.province,city_suburb:p.city_suburb,services_description:p.services_description,
      pricing_method:p.pricing_method,hourly_rate:p.hourly_rate,callout_fee:p.callout_fee,
      // These flags are intentionally false until a separate verified public field exists.
      nhbrc_registered:false,coc_registered:false,insured:false
    }));
    return res.status(200).json({pros});
  } catch (error) {
    console.error('Directory request failed:',error.name);
    return res.status(503).json({error:'Directory temporarily unavailable.'});
  }
};
