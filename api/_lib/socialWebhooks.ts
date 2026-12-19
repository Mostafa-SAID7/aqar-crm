/**
 * The two Meta routes that cannot live behind the CRM's authenticated data API.
 *
 * OAuth comes back as a browser redirect with no Firebase token, so the workspace is carried in a
 * signed `state` instead. The webhook arrives from Meta with a signature and no user at all, so it
 * finds its workspace from the page or Instagram id Meta names in the event, and it refuses any
 * body whose signature does not match the app secret.
 *
 * Neither route trusts its own content: the webhook stores text and ids, and never acts on an
 * instruction inside a comment or a message.
 */
import { randomUUID } from 'node:crypto';
import { getDbPool } from './db.js';
import { completeOAuth, consumeOAuthState, oauthRetryUrl, registerOAuthState, type OAuthStateStore } from './socialAccounts.js';
import { verifyWebhookSignature } from './socialGraph.js';
import { storeWhatsappEvents } from './channels.js';
import { storeLinkedMetaDm, type MetaDmEvent } from './metaChatbotChannel.js';

export async function handleMetaOauth(
  query: Record<string, string | string[] | undefined>,
  stateStore?: OAuthStateStore,
): Promise<{
  status: number;
  body: unknown;
  redirectTo?: string;
}> {
  const read = (key: string) => {
    const value = query[key];
    return (Array.isArray(value) ? value[0] : value) ?? '';
  };
  const appUrl = (process.env.APP_URL ?? '').replace(/\/+$/, '');
  /**
   * A refusal is still a person in a browser, so it goes back into the app with its code, where the
   * screen can say it in Arabic. The English sentence rides along for the logs and for any caller
   * that reads this route as JSON; it is never what the owner is left looking at.
   */
  const failed = (status: number, code: string, message: string) => ({
    status,
    body: { code, error: message },
    redirectTo: appUrl ? `${appUrl}/social?oauth_error=${encodeURIComponent(code)}` : undefined,
  });
  const error = read('error_description') || read('error');
  const code = read('code');
  const state = read('state');
  if (error) {
    // Consume the callback state before either refusing or issuing a fresh retry state.
    // A failed/replayed callback must never leave the original state reusable.
    const retry = state ? oauthRetryUrl(state, error) : null;
    const consumed = state ? await consumeOAuthState(state, stateStore) : null;
    if (retry && consumed) {
      const nextState = new URL(retry).searchParams.get('state');
      if (!nextState || !await registerOAuthState(nextState, stateStore)) {
        return failed(503, 'oauth_state_store_unavailable', 'The connection could not be retried safely. Start again.');
      }
      return { status: 400, body: { code: 'scope_retry', error }, redirectTo: retry };
    }
    if (state && !consumed) {
      return failed(400, 'bad_state', 'This connection link is expired, invalid, or already used. Start again.');
    }
    return failed(400, read('error') === 'access_denied' ? 'oauth_cancelled' : 'meta_error', error);
  }
  if (!code || !state) {
    if (state) await consumeOAuthState(state, stateStore);
    return failed(400, 'missing', 'Meta returned no code.');
  }
  const result = await completeOAuth(state, code);
  if (result.status === 200 && appUrl) {
    return { status: 200, body: result.body, redirectTo: `${appUrl}/social?connected=1` };
  }
  const body = (result.body ?? {}) as { code?: unknown; error?: unknown };
  return failed(
    result.status,
    typeof body.code === 'string' && body.code ? body.code : 'meta_error',
    typeof body.error === 'string' && body.error ? body.error : 'The connection did not complete.',
  );
}

interface MetaChange {
  field?: string;
  value?: Record<string, unknown>;
}

interface MetaEntry {
  id?: string;
  time?: number;
  changes?: MetaChange[];
  messaging?: MetaDmEvent[];
}

export interface MetaWebhookBody {
  object?: string;
  entry?: MetaEntry[];
}

/**
 * A page comment, an Instagram comment, or a direct message, stored as an inbox row. The workspace
 * is whichever one connected that page or account; an event for an account nobody connected is
 * acknowledged and dropped, because Meta must not retry it forever.
 */
export async function storeMetaEvents(body: MetaWebhookBody, fetcher: typeof fetch = fetch): Promise<{ stored: number; unknown: number }> {
  const pool = getDbPool();
  let stored = 0;
  let unknown = 0;
  for (const entry of body.entry ?? []) {
    const channel = body.object === 'page' ? 'messenger' : body.object === 'instagram' ? 'instagram' : null;
    const legacyMessages: MetaDmEvent[] = [];
    for (const event of entry.messaging ?? []) {
      const linked = channel && entry.id ? await storeLinkedMetaDm(channel, entry.id, event, fetcher) : null;
      if (linked?.owned) stored += linked.stored;
      else legacyMessages.push(event);
    }
    if (!(entry.changes?.length) && !legacyMessages.length) continue;
    const candidates = entry.id ? (await pool.query<{ id: string; workspace_id: string; platform: string; external_id: string | null }>(
      `select id, workspace_id, platform, external_id from crm.social_accounts
        where ($2::text is not null and platform = $2 and external_id = $1)
           or ($2::text is null and (external_id = $1 or page_id = $1))
        limit 2`, [entry.id, channel === 'messenger' ? 'facebook_page' : channel === 'instagram' ? 'instagram_business' : null],
    )).rows : [];
    // An ambiguous provider identity must never fall through to somebody else's workspace.
    const account = candidates.length === 1 ? candidates[0] : undefined;
    if (!account) {
      unknown += 1;
      continue;
    }

    for (const change of entry.changes ?? []) {
      const value = change.value ?? {};
      const commentId = typeof value.comment_id === 'string' ? value.comment_id : typeof value.id === 'string' ? value.id : '';
      if (change.field !== 'feed' && change.field !== 'comments') continue;
      if (value.item === 'reaction' || value.verb === 'remove') continue;
      const message = typeof value.message === 'string' ? value.message : typeof value.text === 'string' ? value.text : '';
      if (!commentId || !message) continue;
      const from = (value.from ?? {}) as { name?: string; id?: string; username?: string };
      const result = await pool.query(
        `insert into crm.social_replies
           (id, workspace_id, account_id, kind, external_id, parent_external_id, author_name,
            author_external_id, body, permalink, received_at, status)
         values ($1, $2, $3, 'comment', $4, $5, $6, $7, $8, $9, now(), 'new')
         on conflict (account_id, external_id) do nothing`,
        [
          randomUUID(),
          account.workspace_id,
          account.id,
          commentId,
          typeof value.post_id === 'string' ? value.post_id : (value.media as { id?: string } | undefined)?.id ?? null,
          from.name ?? from.username ?? null,
          from.id ?? null,
          message.slice(0, 4000),
          typeof value.permalink_url === 'string' ? value.permalink_url : null,
        ],
      );
      stored += result.rowCount ?? 0;
    }

    for (const event of legacyMessages) {
      const mid = event.message?.mid;
      const text = event.message?.text;
      const sender = event.sender?.id;
      if (!text || !sender || event.message?.is_echo || event.message?.is_self) continue;
      // The account's own echo is not inbound mail.
      if (account.external_id && sender === account.external_id) continue;
      const result = await pool.query(
        `insert into crm.social_replies
           (id, workspace_id, account_id, kind, external_id, parent_external_id, author_name,
            author_external_id, body, received_at, status)
         values ($1, $2, $3, 'dm', $4, $5, null, $5, $6, now(), 'new')
         on conflict (account_id, external_id) do nothing`,
        [randomUUID(), account.workspace_id, account.id, mid, sender, text.slice(0, 4000)],
      );
      stored += result.rowCount ?? 0;
    }
  }
  return { stored, unknown };
}

/** GET is Meta's subscription handshake; POST is the event. Both are answered as Meta expects. */
export async function handleMetaWebhook(input: {
  method: string;
  query: Record<string, string | string[] | undefined>;
  rawBody: string;
  headers: Record<string, string | string[] | undefined>;
}, fetcher: typeof fetch = fetch): Promise<{ status: number; body: unknown }> {
  const read = (key: string) => {
    const value = input.query[key];
    return (Array.isArray(value) ? value[0] : value) ?? '';
  };
  if (input.method.toUpperCase() === 'GET') {
    const expected = process.env.META_VERIFY_TOKEN;
    if (expected && read('hub.verify_token') === expected && read('hub.mode') === 'subscribe') {
      return { status: 200, body: read('hub.challenge') };
    }
    return { status: 403, body: { error: 'Verification failed.' } };
  }
  const secret = process.env.META_APP_SECRET;
  if (!secret) return { status: 503, body: { error: 'META_APP_SECRET is not set; nothing is accepted.' } };
  const header = input.headers['x-hub-signature-256'];
  const signature = Array.isArray(header) ? header[0] : header;
  if (!(await verifyWebhookSignature(input.rawBody, signature, secret))) {
    return { status: 401, body: { error: 'Signature does not match.' } };
  }
  let parsed: MetaWebhookBody & { object?: string };
  try {
    parsed = JSON.parse(input.rawBody) as MetaWebhookBody & { object?: string };
  } catch {
    return { status: 400, body: { error: 'Body is not JSON.' } };
  }
  // One route, two shapes: WhatsApp arrives under its own object and routes by phone_number_id,
  // everything else is the page and Instagram traffic this route already handled. The signature was
  // checked above, before any of this was parsed.
  if (parsed.object === 'whatsapp_business_account') {
    const result = await storeWhatsappEvents(parsed, fetcher);
    return { status: 200, body: { received: true, channel: 'whatsapp', ...result } };
  }
  const result = await storeMetaEvents(parsed, fetcher);
  return { status: 200, body: { received: true, ...result } };
}
