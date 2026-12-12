// Sends an agent-invite email via Resend. This is the one place in the
// project that runs server-side (a Vercel serverless function), because the
// Resend API key is a secret that can never live in browser-facing code.
//
// Security model: the caller must include the logged-in admin's Supabase
// access token. We use that token to look up the invite through Supabase's
// REST API instead of trusting anything the client sends about which
// company it belongs to — the existing agent_invites RLS policy
// (is_company_admin() + company_id = current_company_id()) means this
// lookup only ever succeeds if the caller genuinely owns that invite.

const SUPABASE_URL = 'https://lbqcowpmvqpimiseamzl.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImxicWNvd3BtdnFwaW1pc2VhbXpsIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODY1NjQxMjIsImV4cCI6MjEwMjE0MDEyMn0.LN9i0Akp5iehjWxO0U0G0E9eYCI5noHzX2bv7ylJrcQ';

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    res.status(405).json({ ok: false, error: 'Method not allowed' });
    return;
  }

  const authHeader = req.headers['authorization'] || '';
  const accessToken = authHeader.replace(/^Bearer\s+/i, '');
  const { inviteId, to } = req.body || {};

  if (!accessToken) { res.status(401).json({ ok: false, error: 'Missing auth token' }); return; }
  if (!inviteId || !to) { res.status(400).json({ ok: false, error: 'Missing inviteId or to' }); return; }
  if (!process.env.RESEND_API_KEY) { res.status(500).json({ ok: false, error: 'Server is missing RESEND_API_KEY' }); return; }

  try {
    // Confirm this is a genuinely authenticated user.
    const userResp = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
      headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${accessToken}` },
    });
    if (!userResp.ok) { res.status(401).json({ ok: false, error: 'Invalid session — please log in again' }); return; }

    // Look up the invite AS THAT USER, so RLS enforces they actually own it.
    const inviteResp = await fetch(
      `${SUPABASE_URL}/rest/v1/agent_invites?id=eq.${encodeURIComponent(inviteId)}&select=id,company_id,used_at,expires_at`,
      { headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${accessToken}` } }
    );
    const invites = await inviteResp.json();
    if (!inviteResp.ok || !Array.isArray(invites) || invites.length === 0) {
      res.status(403).json({ ok: false, error: 'Invite not found, or not yours to send' });
      return;
    }
    const invite = invites[0];
    if (invite.used_at) { res.status(400).json({ ok: false, error: 'This invite has already been used' }); return; }
    if (new Date(invite.expires_at) < new Date()) { res.status(400).json({ ok: false, error: 'This invite has expired' }); return; }

    const companyResp = await fetch(
      `${SUPABASE_URL}/rest/v1/companies?id=eq.${encodeURIComponent(invite.company_id)}&select=name`,
      { headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${accessToken}` } }
    );
    const companies = await companyResp.json();
    const companyName = companies?.[0]?.name || 'your team';

    const origin = `https://${req.headers.host}`;
    const inviteLink = `${origin}/join?token=${invite.id}`;

    const resendResp = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: 'Jurupinjam <noreply@jurupinjam.com>',
        to: [to],
        subject: `You're invited to join ${companyName} on Jurupinjam`,
        html: `
          <p>Hi,</p>
          <p>You've been invited to join <strong>${companyName}</strong> on Jurupinjam as an agent.</p>
          <p><a href="${inviteLink}">Click here to accept the invite and set up your account</a></p>
          <p style="color:#888;font-size:12px">This link expires in 7 days, or as soon as it's used once.</p>
        `,
      }),
    });

    if (!resendResp.ok) {
      const errText = await resendResp.text();
      res.status(502).json({ ok: false, error: 'Email send failed: ' + errText });
      return;
    }

    res.status(200).json({ ok: true });
  } catch (error) {
    res.status(500).json({ ok: false, error: error.message });
  }
};
