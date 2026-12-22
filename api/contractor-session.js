'use strict';
// HomeCraft SA contractor identity endpoint. Deploy to api/contractor-session.js.
// Requires the existing api/_admin-auth.js and Vercel Supabase environment variables.
const { supa, send } = require('./_admin-auth');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const safeProfile = row => ({
  id: row.id,
  business_name: row.business_name,
  primary_trade: row.primary_trade,
  province: row.province,
  city_suburb: row.city_suburb,
  professional_type: row.professional_type,
  application_status: row.application_status
});

module.exports = async function (req, res) {
  if (req.method !== 'GET') return send(res, 405, { error: 'Method not allowed.' });
  res.setHeader('Cache-Control', 'no-store');
  const header = req.headers.authorization || '';
  const match = /^Bearer ([A-Za-z0-9._~-]+)$/.exec(header);
  if (!match) return send(res, 401, { error: 'Please sign in.' });

  try {
    // Validate token with Supabase Auth; never trust a client-provided user ID or email.
    const auth = await supa('/auth/v1/user', { headers: { Authorization: `Bearer ${match[1]}` } }, false);
    if (!auth.ok) return send(res, 401, { error: 'Invalid or expired session.' });
    const user = await auth.json();
    if (!UUID.test(user.id || '') || !user.email || !user.email_confirmed_at) {
      return send(res, 403, { error: 'A verified email account is required.' });
    }

    const fields = 'id,business_name,primary_trade,province,city_suburb,professional_type,application_status,auth_user_id,email';
    const byId = await supa('/rest/v1/sa_pros?select=' + encodeURIComponent(fields) + '&auth_user_id=eq.' + encodeURIComponent(user.id) + '&limit=2');
    if (!byId.ok) return send(res, 503, { error: 'Unable to verify contractor.' });
    const linked = await byId.json();
    if (linked.length > 1) return send(res, 409, { error: 'Account conflict. Contact support.' });
    if (linked.length === 1) {
      const row = linked[0];
      if (row.application_status !== 'approved' || row.email?.trim().toLowerCase() !== user.email.trim().toLowerCase()) {
        return send(res, 403, { error: 'Approved contractor access required.' });
      }
      return send(res, 200, { ok: true, contractor: safeProfile(row) });
    }

    // First login: match the verified email to exactly one approved, unclaimed registration.
    const email = user.email.trim().toLowerCase();
    const byEmail = await supa('/rest/v1/sa_pros?select=' + encodeURIComponent(fields) + '&email=ilike.' + encodeURIComponent(email) + '&limit=3');
    if (!byEmail.ok) return send(res, 503, { error: 'Unable to verify contractor.' });
    const candidates = await byEmail.json();
    if (candidates.length !== 1 || candidates[0].application_status !== 'approved') {
      return send(res, 403, { error: 'Approved contractor registration required.' });
    }
    const row = candidates[0];
    if (row.auth_user_id) return send(res, 403, { error: 'Registration already linked to another account.' });

    // Conditional update prevents two sessions from claiming the same registration.
    const updatePath = '/rest/v1/sa_pros?id=eq.' + encodeURIComponent(row.id) + '&auth_user_id=is.null&application_status=eq.approved&select=' + encodeURIComponent(fields);
    const update = await supa(updatePath, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Prefer: 'return=representation' },
      body: JSON.stringify({ auth_user_id: user.id })
    });
    if (!update.ok) return send(res, 409, { error: 'Unable to link contractor account. Contact support.' });
    const changed = await update.json();
    if (changed.length !== 1) return send(res, 409, { error: 'Contractor account was not linked.' });
    return send(res, 200, { ok: true, contractor: safeProfile(changed[0]) });
  } catch (error) {
    console.error('contractor-session:', error.name);
    return send(res, 503, { error: 'Service temporarily unavailable.' });
  }
};
