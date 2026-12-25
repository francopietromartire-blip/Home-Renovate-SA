'use strict';
// HomeCraft SA: secure project messaging (review version).
// Deploy as api/project-messages.js after authenticated RLS tests.
// GET /api/project-messages?interest_id=<uuid>  : latest 100 messages, oldest first
// POST /api/project-messages { interest_id: <uuid>, message_text: <string> }
const { supa, send, originOK } = require('./_admin-auth');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const BEARER = /^Bearer ([A-Za-z0-9._~-]+)$/;
const json = response => response.json().catch(() => null);
const selectOne = (rows) => Array.isArray(rows) && rows.length === 1 ? rows[0] : null;

module.exports = async function (req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (!['GET', 'POST'].includes(req.method)) {
    res.setHeader('Allow', 'GET, POST');
    return send(res, 405, { error: 'Method not allowed.' });
  }
  if (req.method === 'POST' && !originOK(req)) {
    return send(res, 403, { error: 'Request origin not allowed.' });
  }
  const match = BEARER.exec(req.headers.authorization || '');
  if (!match) return send(res, 401, { error: 'Please sign in.' });

  let interestId;
  let messageText;
  if (req.method === 'GET') {
    if (!req.query || Object.keys(req.query).sort().join(',') !== 'interest_id') {
      return send(res, 400, { error: 'interest_id query parameter required.' });
    }
    interestId = req.query.interest_id;
  } else {
    if (!/^application\/json(?:\s*;|\s*$)/i.test(req.headers['content-type'] || '')) {
      return send(res, 415, { error: 'JSON required.' });
    }
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body) ||
        Object.keys(req.body).sort().join(',') !== 'interest_id,message_text') {
      return send(res, 400, { error: 'Only interest_id and message_text are accepted.' });
    }
    interestId = req.body.interest_id;
    messageText = req.body.message_text;
    if (typeof messageText !== 'string' || messageText.trim().length < 1 ||
        messageText.trim().length > 2000 || messageText.length > 4000) {
      return send(res, 400, { error: 'Message must contain 1 to 2000 characters.' });
    }
    messageText = messageText.trim();
  }
  if (typeof interestId !== 'string' || !UUID.test(interestId)) {
    return send(res, 400, { error: 'Valid interest_id required.' });
  }

  try {
    // Verify the caller with Supabase Auth, not a client-provided sender ID.
    const auth = await supa('/auth/v1/user', {
      headers: { Authorization: 'Bearer ' + match[1] }
    }, false);
    if (!auth.ok) return send(res, 401, { error: 'Invalid or expired session.' });
    const user = await json(auth);
    if (!UUID.test(user?.id || '') || !user?.email_confirmed_at) {
      return send(res, 403, { error: 'Verified account required.' });
    }

    // Privileged metadata reads are strictly scoped to this interest.
    // No privileged reads or writes of project_messages are permitted.
    const interestResponse = await supa('/rest/v1/contractor_project_interests?select=id,project_id,contractor_id,status&id=eq.' + encodeURIComponent(interestId) + '&limit=2');
    if (!interestResponse.ok) return send(res, 502, { error: 'Unable to verify conversation.' });
    const interest = selectOne(await json(interestResponse));
    if (!interest || interest.status !== 'shortlisted') {
      return send(res, 403, { error: 'Conversation not available.' });
    }
    const projectResponse = await supa('/rest/v1/homeowner_projects?select=id,homeowner_user_id&id=eq.' + encodeURIComponent(interest.project_id) + '&limit=2');
    if (!projectResponse.ok) return send(res, 502, { error: 'Unable to verify project.' });
    const project = selectOne(await json(projectResponse));
    if (!project) return send(res, 403, { error: 'Conversation not available.' });

    let permitted = project.homeowner_user_id === user.id;
    if (!permitted) {
      const proResponse = await supa('/rest/v1/sa_pros?select=id,auth_user_id,application_status,email&id=eq.' + encodeURIComponent(interest.contractor_id) + '&limit=2');
      if (!proResponse.ok) return send(res, 502, { error: 'Unable to verify contractor.' });
      const pro = selectOne(await json(proResponse));
      permitted = !!pro && pro.auth_user_id === user.id &&
        pro.application_status === 'approved' &&
        typeof pro.email === 'string' && typeof user.email === 'string' &&
        pro.email.trim().toLowerCase() === user.email.trim().toLowerCase();
    }
    if (!permitted) return send(res, 403, { error: 'Conversation not available.' });

    // IMPORTANT: pass the user's JWT with the publishable key (admin=false).
    // The project_messages SELECT and INSERT RLS policies must also approve.
    const headers = { Authorization: 'Bearer ' + match[1] };
    if (req.method === 'GET') {
      const path = '/rest/v1/project_messages?select=id,interest_id,sender_user_id,message_text,created_at' +
        '&interest_id=eq.' + encodeURIComponent(interestId) +
        '&order=created_at.desc,id.desc&limit=100';
      const response = await supa(path, { headers }, false);
      if (!response.ok) {
        console.error('project-messages GET Supabase status:', response.status);
        return send(res, 502, { error: 'Unable to load messages. Check messaging RLS and grants.' });
      }
      const rows = await json(response);
      if (!Array.isArray(rows)) return send(res, 502, { error: 'Invalid message response.' });
      return send(res, 200, { ok: true, interest_id: interestId, messages: rows.reverse(), limit: 100 });
    }

    const response = await supa('/rest/v1/project_messages?select=id,interest_id,sender_user_id,message_text,created_at', {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json', Prefer: 'return=representation' },
      body: JSON.stringify({ interest_id: interestId, sender_user_id: user.id, message_text: messageText })
    }, false);
    if (!response.ok) {
      console.error('project-messages POST Supabase status:', response.status);
      return send(res, response.status === 403 || response.status === 401 ? 403 : 502,
        { error: 'Unable to send message. Check messaging permissions.' });
    }
    const saved = selectOne(await json(response));
    if (!saved || saved.interest_id !== interestId || saved.sender_user_id !== user.id) {
      return send(res, 502, { error: 'Unable to confirm saved message.' });
    }
    return send(res, 201, { ok: true, message: saved });
  } catch (error) {
    console.error('project-messages:', error.name);
    return send(res, 503, { error: 'Messaging temporarily unavailable.' });
  }
};
