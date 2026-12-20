// Upload as api/admin-analytics.js. Keep tokens only in Vercel environment variables.
const { authorized, send } = require('./_admin-auth');

module.exports = async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return send(res, 405, { error: 'Method not allowed.' });
  }
  try {
    const admin = await authorized(req, res);
    if (!admin) return;
    const token = process.env.VERCEL_ANALYTICS_TOKEN;
    const projectId = process.env.VERCEL_ANALYTICS_PROJECT_ID;
    const teamId = process.env.VERCEL_ANALYTICS_TEAM_ID;
    if (!token || !projectId) return send(res, 503, { error: 'Analytics configuration incomplete.' });

    const until = Date.now();
    const since = until - 7 * 24 * 60 * 60 * 1000;
    const params = new URLSearchParams({ projectId, since: String(since), until: String(until) });
    if (teamId) params.set('teamId', teamId);
    const response = await fetch('https://api.vercel.com/v1/query/web-analytics/visits/count?' + params, {
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(10000)
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      // Show only Vercel's error category, not its raw body or any credentials.
      const upstreamCode = typeof body?.error?.code === 'string' ? body.error.code.slice(0, 80) : null;
      return send(res, 502, { error: 'Vercel Analytics request rejected.', upstreamStatus: response.status, upstreamCode });
    }
    const pageviews = body?.data?.pageviews;
    const visitors = body?.data?.visitors;
    if (!Number.isFinite(pageviews) || !Number.isFinite(visitors)) {
      return send(res, 502, { error: 'Analytics response format needs adjustment.', dataFields: body?.data && typeof body.data === 'object' ? Object.keys(body.data).slice(0, 12) : [] });
    }
    return send(res, 200, { period: 'Last 7 days', pageviews, visitors });
  } catch {
    return send(res, 503, { error: 'Analytics temporarily unavailable.' });
  }
};
