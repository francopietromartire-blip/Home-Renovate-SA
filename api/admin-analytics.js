// Save this file as api/admin-analytics.js in HomeCraft SA.
// Vercel access tokens are read ONLY on the server from environment variables.
const { authorized, send } = require('./_admin-auth');

module.exports = async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return send(res, 405, { error: 'Method not allowed.' });
  }
  try {
    const admin = await authorized(req, res);
    if (!admin) return; // authorized() already sent 401/403 when appropriate

    const token = process.env.VERCEL_ANALYTICS_TOKEN;
    const projectId = process.env.VERCEL_ANALYTICS_PROJECT_ID;
    const teamId = process.env.VERCEL_ANALYTICS_TEAM_ID;
    if (!token || !projectId) {
      return send(res, 503, { error: 'Analytics server configuration is incomplete.' });
    }

    const since = new Date();
    since.setUTCDate(since.getUTCDate() - 7);
    const params = new URLSearchParams({ projectId, since: since.toISOString() });
    if (teamId) params.set('teamId', teamId);
    const url = 'https://api.vercel.com/v1/query/web-analytics/visits/count?' + params;
    const response = await fetch(url, {
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(10000)
    });
    if (!response.ok) {
      return send(res, 502, { error: `Vercel Analytics request failed (${response.status}). Check token permissions and project settings.` });
    }
    const result = await response.json();
    const pageviews = result?.data?.pageviews;
    const visitors = result?.data?.visitors;
    if (!Number.isFinite(pageviews) || !Number.isFinite(visitors)) {
      return send(res, 502, { error: 'Unexpected analytics response format.' });
    }
    return send(res, 200, { period: 'Last 7 days', pageviews, visitors });
  } catch (err) {
    return send(res, 503, { error: 'Analytics temporarily unavailable.' });
  }
};
