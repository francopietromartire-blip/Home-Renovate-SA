'use strict';
// HomeCraft SA: interests and secure homeowner decisions for projects owned by the signed-in homeowner.
// Place in api/homeowner-project-interests.js. Requires existing _admin-auth.js.
const { supa, send } = require('./_admin-auth');
const bearer = /^Bearer ([A-Za-z0-9._~-]+)$/;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const readJson = response => response.json().catch(() => null);

module.exports = async function (req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (!['GET', 'PATCH'].includes(req.method)) {
    res.setHeader('Allow', 'GET, PATCH');
    return send(res, 405, { error: 'Method not allowed.' });
  }
  const match = bearer.exec(req.headers.authorization || '');
  if (!match) return send(res, 401, { error: 'Please sign in.' });

  try {
    // Authenticate against Supabase Auth, never trust an ID from the request.
    const authResponse = await supa('/auth/v1/user', {
      headers: { Authorization: 'Bearer ' + match[1] }
    }, false);
    if (!authResponse.ok) return send(res, 401, { error: 'Invalid or expired session.' });
    const user = await readJson(authResponse);
    if (!uuid.test(user?.id || '') || !user?.email_confirmed_at) {
      return send(res, 403, { error: 'Verified account required.' });
    }

    if (req.method === 'PATCH') {
      // Require same-origin browser requests and JSON; never trust a client-supplied user ID.
      const origin = req.headers.origin;
      const host = req.headers.host;
      if (!origin || !host || !/^https:\/\//.test(origin) || new URL(origin).host !== host) {
        return send(res, 403, { error: 'Invalid request origin.' });
      }
      if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] || '')) {
        return send(res, 415, { error: 'JSON required.' });
      }
      const body = req.body;
      if (!body || typeof body !== 'object' || Array.isArray(body) ||
          Object.keys(body).sort().join(',') !== 'contractor_id,project_id,status') {
        return send(res, 400, { error: 'Invalid request.' });
      }
      const projectId = body.project_id;
      const contractorId = body.contractor_id;
      if (!Number.isSafeInteger(projectId) || projectId <= 0 ||
          !uuid.test(contractorId || '') || !['shortlisted', 'declined'].includes(body.status)) {
        return send(res, 400, { error: 'Invalid contractor decision.' });
      }
      const ownerPath = '/rest/v1/homeowner_projects?select=id&id=eq.' + projectId
        + '&homeowner_user_id=eq.' + encodeURIComponent(user.id) + '&limit=1';
      const ownerResponse = await supa(ownerPath);
      if (!ownerResponse.ok) return send(res, 502, { error: 'Unable to verify project ownership.' });
      const owned = await readJson(ownerResponse);
      if (!Array.isArray(owned)) return send(res, 502, { error: 'Invalid ownership response.' });
      if (owned.length !== 1) return send(res, 403, { error: 'Project not available to this homeowner.' });
      // Only currently approved contractors may receive a homeowner decision.
      const proResponse = await supa('/rest/v1/sa_pros?select=id&id=eq.' + contractorId
        + '&application_status=eq.approved&limit=1');
      if (!proResponse.ok) return send(res, 502, { error: 'Unable to verify contractor.' });
      const pros = await readJson(proResponse);
      if (!Array.isArray(pros)) return send(res, 502, { error: 'Invalid contractor response.' });
      if (pros.length !== 1) return send(res, 409, { error: 'Contractor is not approved.' });
      // Conditional update is atomic: no changes to already shortlisted/declined records.
      const updatePath = '/rest/v1/contractor_project_interests?project_id=eq.' + projectId
        + '&contractor_id=eq.' + contractorId + '&status=eq.interested';
      const updatedResponse = await supa(updatePath, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Prefer: 'return=representation' },
        body: JSON.stringify({ status: body.status })
      });
      if (!updatedResponse.ok) return send(res, 502, { error: 'Unable to update contractor status.' });
      const updated = await readJson(updatedResponse);
      if (!Array.isArray(updated) || updated.length > 1) return send(res, 502, { error: 'Unexpected update response.' });
      if (!updated.length) return send(res, 409, { error: 'Interest is no longer available for this decision. Refresh the list.' });
      return send(res, 200, { ok: true, project_id: projectId, contractor_id: contractorId, status: body.status });
    }

    // Privileged queries must enforce ownership explicitly. Do not accept project IDs.
    const projectPath = '/rest/v1/homeowner_projects?select=id'
      + '&homeowner_user_id=eq.' + encodeURIComponent(user.id) + '&limit=101';
    const projectResponse = await supa(projectPath);
    if (!projectResponse.ok) return send(res, 502, { error: 'Unable to verify project ownership.' });
    const projects = await readJson(projectResponse);
    if (!Array.isArray(projects)) return send(res, 502, { error: 'Invalid project response.' });
    if (projects.length > 100) return send(res, 413, { error: 'Too many projects for this request.' });
    if (!projects.length) return send(res, 200, { ok: true, interests: [] });
    const ids = projects.map(p => p.id).filter(id => Number.isSafeInteger(id) && id > 0);
    if (ids.length !== projects.length) return send(res, 502, { error: 'Invalid project identifiers.' });

    // Fetch interests only for the caller's verified projects.
    const interestPath = '/rest/v1/contractor_project_interests?select=id,project_id,contractor_id,status,created_at'
      + '&project_id=in.(' + ids.join(',') + ')&order=created_at.desc&limit=1001';
    const interestResponse = await supa(interestPath);
    if (!interestResponse.ok) return send(res, 502, { error: 'Unable to retrieve interests.' });
    const interests = await readJson(interestResponse);
    if (!Array.isArray(interests)) return send(res, 502, { error: 'Invalid interest response.' });
    if (interests.length > 1000) return send(res, 413, { error: 'Too many interests for this request.' });
    if (!interests.length) return send(res, 200, { ok: true, interests: [] });

    // Only minimal public-facing contractor details. No email, phone or auth_user_id.
    const contractorIds = [...new Set(interests.map(i => i.contractor_id))];
    if (contractorIds.some(id => !uuid.test(id || ''))) {
      return send(res, 502, { error: 'Invalid contractor identifiers.' });
    }
    const contractorPath = '/rest/v1/sa_pros?select=id,business_name,primary_trade,city_suburb,province,application_status'
      + '&id=in.(' + contractorIds.join(',') + ')&limit=1001';
    const contractorResponse = await supa(contractorPath);
    if (!contractorResponse.ok) return send(res, 502, { error: 'Unable to retrieve contractor profiles.' });
    const contractors = await readJson(contractorResponse);
    if (!Array.isArray(contractors)) return send(res, 502, { error: 'Invalid contractor response.' });
    const approved = new Map(contractors.filter(c => c.application_status === 'approved').map(c => [c.id, c]));
    const output = interests.flatMap(i => {
      const c = approved.get(i.contractor_id);
      if (!c) return [];
      return [{
        id: i.id,
        project_id: i.project_id,
        contractor_id: i.contractor_id,
        business_name: c.business_name,
        primary_trade: c.primary_trade,
        city_suburb: c.city_suburb,
        province: c.province,
        status: i.status,
        created_at: i.created_at
      }];
    });
    return send(res, 200, { ok: true, interests: output });
  } catch (error) {
    console.error('homeowner-project-interests:', error.name);
    return send(res, 503, { error: 'Service temporarily unavailable.' });
  }
};
