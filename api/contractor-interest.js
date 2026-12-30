'use strict';
// HomeCraft SA: authenticated contractor interest endpoint.
// Deploy as api/contractor-interest.js. No changes to existing files required.
const { supa, send, originOK } = require('./_admin-auth');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const BEARER = /^Bearer ([A-Za-z0-9._~-]+)$/;
const fields = 'id,email,auth_user_id,application_status';

async function readJson(response) {
  return response.json().catch(() => null);
}

module.exports = async function (req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST' && req.method !== 'GET') {
    res.setHeader('Allow', 'GET, POST');
    return send(res, 405, { error: 'Method not allowed.' });
  }
  if (req.method === 'POST' && !originOK(req)) {
    return send(res, 403, { error: 'Request origin not allowed.' });
  }
  const match = BEARER.exec(req.headers.authorization || '');
  if (!match) return send(res, 401, { error: 'Please sign in.' });
  try {
    // Validate the caller with Supabase Auth using the public key, not a supplied user ID.
    const auth = await supa('/auth/v1/user', {
      headers: { Authorization: `Bearer ${match[1]}` }
    }, false);
    if (!auth.ok) return send(res, 401, { error: 'Invalid or expired session.' });
    const user = await readJson(auth);
    if (!UUID.test(user?.id || '') || !user?.email || !user.email_confirmed_at) {
      return send(res, 403, { error: 'A verified email account is required.' });
    }

    // Server-side privileged lookup. Never accept contractor_id from the browser.
    const contractorPath = '/rest/v1/sa_pros?select=' + encodeURIComponent(fields)
      + '&auth_user_id=eq.' + encodeURIComponent(user.id) + '&limit=2';
    const contractorResult = await supa(contractorPath);
    if (!contractorResult.ok) return send(res, 503, { error: 'Unable to verify contractor.' });
    const contractors = await readJson(contractorResult);
    if (!Array.isArray(contractors) || contractors.length !== 1) {
      return send(res, 403, { error: 'Approved, linked contractor account required. Sign in through Contractor Sign In first.' });
    }
    const contractor = contractors[0];
    if (contractor.application_status !== 'approved' ||
        contractor.email?.trim().toLowerCase() !== user.email.trim().toLowerCase()) {
      return send(res, 403, { error: 'Approved contractor access required.' });
    }

    if (req.method === 'GET') {
      // Only return this contractor's own project IDs, for Already Interested buttons.
      const path = '/rest/v1/contractor_project_interests?select=id,project_id,status'
        + '&contractor_id=eq.' + encodeURIComponent(contractor.id) + '&limit=1000';
      const result = await supa(path);
      if (!result.ok) return send(res, 502, { error: 'Unable to retrieve interests.' });
      const interests = await readJson(result);
      if (!Array.isArray(interests)) return send(res, 502, { error: 'Invalid interest response.' });
      // Enrich only this authenticated contractor's shortlisted interests with project titles.
      // Never return homeowner names, email addresses, phone numbers or private project fields.
      const shortlistedIds = [...new Set(interests.filter(i => i.status === 'shortlisted')
        .map(i => i.project_id))];
      if (shortlistedIds.some(id => !Number.isSafeInteger(id) || id <= 0)) {
        return send(res, 502, { error: 'Invalid project reference.' });
      }
      let titles = new Map();
      if (shortlistedIds.length) {
        const titlePath = '/rest/v1/homeowner_projects?select=id,project_title'
          + '&id=in.(' + shortlistedIds.join(',') + ')&limit=1000';
        const titleResponse = await supa(titlePath);
        if (!titleResponse.ok) return send(res, 502, { error: 'Unable to retrieve shortlisted project titles.' });
        const rows = await readJson(titleResponse);
        if (!Array.isArray(rows)) return send(res, 502, { error: 'Invalid project title response.' });
        titles = new Map(rows.map(p => [p.id, p.project_title]));
      }
      const notifications = interests.filter(i => i.status === 'shortlisted').map(i => ({
        project_id: i.project_id,
        project_title: titles.get(i.project_id) || 'Project #' + i.project_id,
        status: 'shortlisted'
      }));
      return send(res, 200, { ok: true, interests, notifications });
    }

    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      return send(res, 400, { error: 'JSON object required.' });
    }
    const projectId = req.body.project_id;
    if (!Number.isSafeInteger(projectId) || projectId <= 0) {
      return send(res, 400, { error: 'Valid numeric project_id required.' });
    }
    // Verify project approval on the server before inserting.
    const projectPath = '/rest/v1/homeowner_projects?select=id,project_status'
      + '&id=eq.' + projectId + '&limit=1';
    const projectResult = await supa(projectPath);
    if (!projectResult.ok) return send(res, 502, { error: 'Unable to verify project.' });
    const projects = await readJson(projectResult);
    if (!Array.isArray(projects) || projects.length !== 1 || projects[0].project_status !== 'Approved') {
      return send(res, 404, { error: 'Approved project not found.' });
    }

    const insert = await supa('/rest/v1/contractor_project_interests', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Prefer: 'return=representation' },
      body: JSON.stringify({ contractor_id: contractor.id, project_id: projectId, status: 'interested' })
    });
    if (!insert.ok) {
      const problem = await readJson(insert);
      if (insert.status === 409 && problem?.code === '23505') {
        return send(res, 409, { error: 'Already interested in this project.', already_interested: true });
      }
      console.error('contractor-interest: insert failed', insert.status, problem?.code || 'unknown');
      return send(res, 502, { error: 'Unable to record interest.' });
    }
    const saved = await readJson(insert);
    if (!Array.isArray(saved) || saved.length !== 1) {
      return send(res, 502, { error: 'Unable to confirm saved interest.' });
    }
    return send(res, 201, { ok: true, project_id: saved[0].project_id, status: saved[0].status });
  } catch (error) {
    console.error('contractor-interest:', { name: error?.name, code: error?.code || null, message: error?.message });
    return send(res, 503, { error: 'Service temporarily unavailable.' });
  }
};
