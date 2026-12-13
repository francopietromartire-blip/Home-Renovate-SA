'use strict';
const { supa, send } = require('./_admin-auth');

// Public endpoint: return only non-sensitive fields from approved projects.
module.exports = async function (req, res) {
  if (req.method !== 'GET') return send(res, 405, { error: 'Method not allowed.' });
  res.setHeader('Cache-Control', 'no-store');
  try {
    const fields = 'project_title,trade_category,project_location,project_description,status';
    const path = '/rest/v1/homeowner_projects?select=' + encodeURIComponent(fields)
      + '&status=eq.Approved&order=created_at.desc&limit=100';
    const result = await supa(path);
    if (!result.ok) return send(res, 502, { error: 'Unable to retrieve approved projects.' });
    const rows = await result.json();
    const projects = (Array.isArray(rows) ? rows : [])
      .filter(row => row.status === 'Approved')
      .map(({ project_title, trade_category, project_location, project_description, status }) => ({
        project_title, trade_category, project_location, project_description, status
      }));
    return send(res, 200, { projects });
  } catch (error) {
    console.error('approved-projects', error.name);
    return send(res, 503, { error: 'Service temporarily unavailable.' });
  }
};
