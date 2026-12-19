/**
 * The account: the client's page, the token that publishes as it, and the voice the writing is in.
 *
 * A token is sealed before it is stored (secretBox) and is never returned to the browser, not even
 * masked beyond its hint. The screen learns whether a token exists and when it was last checked;
 * it never learns the token.
 *
 * Two ways in, both real:
 *   - the OAuth route (api/social/oauth.ts), which is the only one that survives App Review;
 *   - a pasted page token, which is how a page he administers can be connected today, before the
 *     review, because a page token minted for a page the user administers works at Standard Access.
 */
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { getDbPool, type AuthUser, type DbApiResult } from './db.js';
import { encryptionConfigured, openSecret, sealSecret } from './secretBox.js';
import {
  exchangeCodeForToken,
  exchangeLongLivedToken,
  listManagedPages,
  oauthDialogUrl,
  REQUIRED_SCOPES,
  graphBase,
} from './socialGraph.js';

export function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

export function text(value: unknown, max = 4000): string {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

export function num(value: unknown): number | null {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

const PLATFORMS = ['facebook_page', 'instagram_business'] as const;
export type Platform = (typeof PLATFORMS)[number];

export interface AccountRow {
  id: string;
  workspace_id: string;
  company_id: string | null;
  platform: Platform;
  external_id: string | null;
  page_id: string | null;
  display_name: string | null;
  status: 'pending' | 'connected' | 'needs_reauth' | 'disabled';
  token_ciphertext: string | null;
  token_expires_at: Date | null;
  scopes: string[];
  brand_voice: Record<string, unknown>;
  timezone: string;
  connected_at: Date | null;
  last_checked_at: Date | null;
  created_at: Date;
  company_name?: string | null;
}

const ACCOUNT_COLUMNS = `a.id, a.workspace_id, a.company_id, a.platform, a.external_id, a.page_id,
  a.display_name, a.status, a.token_ciphertext, a.token_expires_at, a.scopes, a.brand_voice,
  a.timezone, a.connected_at, a.last_checked_at, a.created_at, c.name_ar company_name`;

/** What the screen may see. The token is not in it, and there is no shape of this object that carries one. */
export function publicAccount(row: AccountRow) {
  return {
    id: row.id,
    companyId: row.company_id,
    companyName: row.company_name ?? null,
    platform: row.platform,
    externalId: row.external_id,
    pageId: row.page_id,
    displayName: row.display_name,
    status: row.status,
    hasToken: Boolean(row.token_ciphertext),
    tokenExpiresAt: row.token_expires_at ? row.token_expires_at.toISOString() : null,
    scopes: row.scopes ?? [],
    brandVoice: row.brand_voice ?? {},
    timezone: row.timezone,
    connectedAt: row.connected_at ? row.connected_at.toISOString() : null,
    lastCheckedAt: row.last_checked_at ? row.last_checked_at.toISOString() : null,
    createdAt: row.created_at.toISOString(),
  };
}

async function loadAccount(workspaceId: string, id: string): Promise<AccountRow | null> {
  const result = await getDbPool().query<AccountRow>(
    `select ${ACCOUNT_COLUMNS} from crm.social_accounts a
       left join crm.companies c on c.id = a.company_id
      where a.id = $1 and a.workspace_id = $2`,
    [id, workspaceId],
  );
  return result.rows[0] ?? null;
}

export async function listSocialAccounts(user: AuthUser): Promise<DbApiResult> {
  const result = await getDbPool().query<AccountRow>(
    `select ${ACCOUNT_COLUMNS}, 
            (select count(*)::int from crm.social_posts p where p.account_id = a.id and p.status = 'published') published,
            (select count(*)::int from crm.social_replies r where r.account_id = a.id and r.status in ('new', 'drafted')) inbox
       from crm.social_accounts a
       left join crm.companies c on c.id = a.company_id
      where a.workspace_id = $1
      order by a.created_at asc`,
    [user.uid],
  );
  return {
    status: 200,
    body: {
      accounts: result.rows.map((row) => ({
        ...publicAccount(row),
        published: (row as AccountRow & { published?: number }).published ?? 0,
        inbox: (row as AccountRow & { inbox?: number }).inbox ?? 0,
      })),
      encryptionConfigured: encryptionConfigured(),
      requiredScopes: REQUIRED_SCOPES,
      oauthConfigured: Boolean(process.env.META_APP_ID && process.env.META_APP_SECRET),
      graphVersion: graphBase().split('/').pop(),
    },
  };
}

/** Create the row, or update the parts of it the owner controls: the client, the name, the voice. */
export async function saveSocialAccount(user: AuthUser, body: unknown): Promise<DbApiResult> {
  const payload = asRecord(body);
  const id = text(payload.id, 80) || randomUUID();
  const platform = text(payload.platform, 40) as Platform;
  if (!PLATFORMS.includes(platform)) {
    return { status: 400, body: { code: 'bad_platform', error: 'Say whether this is a page or an Instagram account.' } };
  }
  const companyId = text(payload.companyId, 80) || null;
  const displayName = text(payload.displayName, 200) || null;
  const timezone = text(payload.timezone, 60) || 'Africa/Cairo';
  const brandVoice = asRecord(payload.brandVoice);
  const voice = {
    tone: text(brandVoice.tone, 400),
    audience: text(brandVoice.audience, 400),
    avoid: Array.isArray(brandVoice.avoid) ? brandVoice.avoid.map((entry) => text(entry, 200)).filter(Boolean).slice(0, 20) : [],
    facts: Array.isArray(brandVoice.facts) ? brandVoice.facts.map((entry) => text(entry, 300)).filter(Boolean).slice(0, 30) : [],
  };
  if (companyId) {
    const exists = await getDbPool().query('select 1 from crm.companies where id = $1 and workspace_id = $2', [
      companyId,
      user.uid,
    ]);
    if (!exists.rowCount) return { status: 404, body: { code: 'no_company', error: 'No such company in this workspace.' } };
  }
  const result = await getDbPool().query<AccountRow>(
    `insert into crm.social_accounts (id, workspace_id, company_id, platform, display_name, brand_voice, timezone)
     values ($1, $2, $3, $4, $5, $6::jsonb, $7)
     on conflict (id) do update
        set company_id = excluded.company_id,
            display_name = excluded.display_name,
            brand_voice = excluded.brand_voice,
            timezone = excluded.timezone,
            updated_at = now()
      where crm.social_accounts.workspace_id = $2
     returning id`,
    [id, user.uid, companyId, platform, displayName, JSON.stringify(voice), timezone],
  );
  if (!result.rowCount) return { status: 404, body: { code: 'not_found', error: 'No such account.' } };
  const row = await loadAccount(user.uid, id);
  return { status: 200, body: { account: row ? publicAccount(row) : null } };
}

/**
 * Attach a page token by hand. The token is checked against the page before it is stored: a token
 * that cannot read the page it claims is refused here rather than at the first publish, which is
 * the difference between a connection that is real and one that only looks connected.
 */
export async function connectSocialAccount(user: AuthUser, body: unknown, fetcher: typeof fetch = fetch): Promise<DbApiResult> {
  const payload = asRecord(body);
  const id = text(payload.id, 80);
  if (!id) return { status: 400, body: { code: 'no_id', error: 'Which account?' } };
  const account = await loadAccount(user.uid, id);
  if (!account) return { status: 404, body: { code: 'not_found', error: 'No such account.' } };
  if (!encryptionConfigured()) {
    return {
      status: 409,
      body: {
        code: 'no_encryption_key',
        error: 'ASSISTANT_ENCRYPTION_KEY is not set, so a token cannot be stored safely. Set it before connecting.',
      },
    };
  }
  const token = text(payload.token, 2000);
  if (!token) return { status: 400, body: { code: 'no_token', error: 'Paste the page access token.' } };
  const externalId = text(payload.externalId, 120) || account.external_id;
  if (!externalId) return { status: 400, body: { code: 'no_external_id', error: 'Paste the page or account id.' } };

  // Read the object back with the token: this is the check that the token is for this page.
  let checked: Response;
  try {
    checked = await fetcher(`${graphBase()}/${encodeURIComponent(externalId)}?fields=id,name`, {
      headers: { Authorization: `Bearer ${token}` },
    });
  } catch (err) {
    return { status: 502, body: { code: 'graph_unreachable', error: err instanceof Error ? err.message : 'Meta did not answer.' } };
  }
  const read = (await checked.json().catch(() => ({}))) as { id?: string; name?: string; error?: { message?: string } };
  if (!checked.ok || !read.id) {
    return {
      status: 400,
      body: { code: 'token_refused', error: read.error?.message ?? 'The token cannot read that page.' },
    };
  }

  const sealed = sealSecret(token);
  await getDbPool().query(
    `update crm.social_accounts
        set token_ciphertext = $3, external_id = $4, display_name = coalesce($5, display_name),
            status = 'connected', connected_at = coalesce(connected_at, now()), last_checked_at = now(),
            updated_at = now()
      where id = $1 and workspace_id = $2`,
    [id, user.uid, sealed, read.id, read.name ?? null],
  );
  const row = await loadAccount(user.uid, id);
  return { status: 200, body: { account: row ? publicAccount(row) : null } };
}

/** The token for a call, opened for the length of that call. Never returned to a caller. */
export async function accountToken(
  workspaceId: string,
  accountId: string,
): Promise<{ ok: true; token: string; account: AccountRow } | { ok: false; result: DbApiResult }> {
  const account = await loadAccount(workspaceId, accountId);
  if (!account) return { ok: false, result: { status: 404, body: { code: 'not_found', error: 'No such account.' } } };
  if (!account.token_ciphertext) {
    return {
      ok: false,
      result: {
        status: 409,
        body: { code: 'not_connected', error: 'This account has no token yet. Connect it before publishing.' },
      },
    };
  }
  try {
    return { ok: true, token: openSecret(account.token_ciphertext), account };
  } catch {
    await getDbPool().query(
      `update crm.social_accounts set status = 'needs_reauth', updated_at = now() where id = $1 and workspace_id = $2`,
      [accountId, workspaceId],
    );
    return {
      ok: false,
      result: {
        status: 409,
        body: { code: 'token_unreadable', error: 'The stored token cannot be opened. Connect the account again.' },
      },
    };
  }
}

export async function disconnectSocialAccount(user: AuthUser, body: unknown): Promise<DbApiResult> {
  const id = text(asRecord(body).id, 80);
  if (!id) return { status: 400, body: { code: 'no_id', error: 'Which account?' } };
  const result = await getDbPool().query(
    `update crm.social_accounts
        set token_ciphertext = null, status = 'pending', updated_at = now()
      where id = $1 and workspace_id = $2`,
    [id, user.uid],
  );
  if (!result.rowCount) return { status: 404, body: { code: 'not_found', error: 'No such account.' } };
  return { status: 200, body: { disconnected: true } };
}

/**
 * A state string that names the workspace and cannot be forged: HMAC under the app secret. It also
 * carries the scopes Meta has already refused for this connection, so a retry asks for the rest
 * instead of walking into the same refusal again.
 */
type OAuthStatePayload = {
  workspaceId: string;
  accountId: string;
  dropped: string[];
  expiresAt: number;
};

export type OAuthStateStore = {
  query: (sql: string, params: unknown[]) => Promise<{ rowCount?: number | null }>;
};

export function signOAuthState(workspaceId: string, accountId: string, dropped: string[] = []): string | null {
  const secret = process.env.META_APP_SECRET;
  if (!secret) return null;
  const stamp = Date.now().toString(36);
  const nonce = randomUUID();
  const body = `${workspaceId}.${accountId}.${stamp}.${dropped.length ? dropped.join(',') : '-'}.${nonce}`;
  const mac = createHmac('sha256', secret).update(body).digest('base64url');
  return `${Buffer.from(body, 'utf8').toString('base64url')}.${mac}`;
}

export function readOAuthState(state: string): OAuthStatePayload | null {
  const secret = process.env.META_APP_SECRET;
  if (!secret) return null;
  const [encoded, mac, ...extra] = state.split('.');
  if (!encoded || !mac || extra.length) return null;
  let body: string;
  try {
    body = Buffer.from(encoded, 'base64url').toString('utf8');
  } catch {
    return null;
  }
  const expected = createHmac('sha256', secret).update(body).digest('base64url');
  const actualBytes = Buffer.from(mac);
  const expectedBytes = Buffer.from(expected);
  if (actualBytes.length !== expectedBytes.length || !timingSafeEqual(actualBytes, expectedBytes)) return null;
  const [workspaceId, accountId, stamp, droppedRaw, nonce, ...unexpected] = body.split('.');
  if (!workspaceId || !accountId || !stamp || !nonce || unexpected.length) return null;
  // A state is good for ten minutes: it is a redirect, not a session. Future-issued states are invalid.
  const issuedAt = Number.parseInt(stamp, 36);
  const age = Date.now() - issuedAt;
  if (!Number.isFinite(issuedAt) || age < 0 || age > 10 * 60_000) return null;
  const dropped = droppedRaw && droppedRaw !== '-' ? droppedRaw.split(',').filter(Boolean) : [];
  return { workspaceId, accountId, dropped, expiresAt: issuedAt + 10 * 60_000 };
}

function oauthStateHash(state: string): string {
  return createHash('sha256').update(state).digest('hex');
}

/** Store only a hash of the signed state; the raw browser credential is never persisted. */
export async function registerOAuthState(
  state: string,
  store: OAuthStateStore = getDbPool(),
): Promise<boolean> {
  const parsed = readOAuthState(state);
  if (!parsed) return false;
  const result = await store.query(
    `insert into crm.social_oauth_states
       (state_hash, workspace_id, account_id, dropped_scopes, expires_at)
     values ($1, $2, $3, $4, to_timestamp($5 / 1000.0))
     on conflict (state_hash) do nothing`,
    [oauthStateHash(state), parsed.workspaceId, parsed.accountId, parsed.dropped, parsed.expiresAt],
  );
  return result.rowCount === 1;
}

/** Atomically consume a state once. Concurrent callbacks can produce only one successful update. */
export async function consumeOAuthState(
  state: string,
  store: OAuthStateStore = getDbPool(),
): Promise<OAuthStatePayload | null> {
  const parsed = readOAuthState(state);
  if (!parsed) return null;
  const result = await store.query(
    `update crm.social_oauth_states
        set consumed_at = now()
      where state_hash = $1 and workspace_id = $2 and account_id = $3
        and dropped_scopes = $4::text[] and consumed_at is null and expires_at > now()
      returning state_hash`,
    [oauthStateHash(state), parsed.workspaceId, parsed.accountId, parsed.dropped],
  );
  return result.rowCount === 1 ? parsed : null;
}

/** The scopes Meta named in an "Invalid Scopes: ..." refusal, kept to the ones we asked for. */
export function refusedScopes(errorDescription: string): string[] {
  const match = /invalid scopes?:?\s*([^.]*)/i.exec(errorDescription);
  if (!match) return [];
  return match[1]
    .split(/[,\s]+/)
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => (REQUIRED_SCOPES as readonly string[]).includes(entry));
}

/**
 * The dialog to send the owner back to after Meta refused one of the scopes. Meta fails the whole
 * login over a single ungrantable scope, which would leave him unable to connect at all; dropping
 * the named scopes and asking again costs that one feature instead. Returns null when there is
 * nothing new to drop, so a refusal cannot loop.
 */
export function oauthRetryUrl(state: string, errorDescription: string): string | null {
  const parsed = readOAuthState(state);
  if (!parsed) return null;
  const appId = process.env.META_APP_ID;
  const appUrl = (process.env.APP_URL ?? '').replace(/\/+$/, '');
  if (!appId || !process.env.META_APP_SECRET || !appUrl) return null;
  const dropped = Array.from(new Set([...parsed.dropped, ...refusedScopes(errorDescription)]));
  if (dropped.length === parsed.dropped.length) return null;
  const scopes = REQUIRED_SCOPES.filter((scope) => !dropped.includes(scope));
  if (!scopes.length) return null;
  const nextState = signOAuthState(parsed.workspaceId, parsed.accountId, dropped);
  if (!nextState) return null;
  return oauthDialogUrl({ appId, redirectUri: `${appUrl}/api/social/oauth`, state: nextState, scopes });
}

/** The URL the owner is sent to, for the account he is connecting. */
export async function oauthStart(user: AuthUser, body: unknown): Promise<DbApiResult> {
  const payload = asRecord(body);
  const id = text(payload.id, 80);
  const appId = process.env.META_APP_ID;
  const appUrl = text(payload.redirectBase, 300) || process.env.APP_URL || '';
  if (!appId || !process.env.META_APP_SECRET) {
    return {
      status: 409,
      body: {
        code: 'oauth_not_configured',
        error: 'META_APP_ID and META_APP_SECRET are not set. Connect with a page token for now, or set them.',
      },
    };
  }
  if (!appUrl) {
    return { status: 409, body: { code: 'no_app_url', error: 'APP_URL is not set, so Meta has nowhere to return to.' } };
  }
  const account = id ? await loadAccount(user.uid, id) : null;
  if (id && !account) return { status: 404, body: { code: 'not_found', error: 'No such account.' } };
  const state = signOAuthState(user.uid, id || 'new');
  if (!state) return { status: 409, body: { code: 'no_app_secret', error: 'META_APP_SECRET is not set.' } };
  if (!await registerOAuthState(state)) {
    return { status: 503, body: { code: 'oauth_state_store_unavailable', error: 'The connection could not be started safely. Try again.' } };
  }
  const url = oauthDialogUrl({
    appId,
    redirectUri: `${appUrl.replace(/\/+$/, '')}/api/social/oauth`,
    state,
    scopes: REQUIRED_SCOPES,
  });
  return { status: 200, body: { url } };
}

/**
 * The other half of the OAuth route: a code becomes a long-lived user token, the pages it
 * administers become connected accounts, and each page's own token is sealed. A page that already
 * has an account row is updated in place rather than duplicated.
 */
export async function completeOAuth(state: string, code: string, fetcher: typeof fetch = fetch): Promise<DbApiResult> {
  const signed = readOAuthState(state);
  if (!signed) return { status: 400, body: { code: 'bad_state', error: 'This connection link is expired, invalid, or already used. Start again.' } };
  // Check local encryption readiness before consuming the one-time state, so configuration
  // failures do not strand a valid browser flow.
  if (!encryptionConfigured()) {
    return {
      status: 409,
      body: {
        code: 'no_encryption_key',
        error: 'ASSISTANT_ENCRYPTION_KEY is not set, so a page token cannot be stored safely. Set it before connecting.',
      },
    };
  }
  const parsed = await consumeOAuthState(state);
  if (!parsed) return { status: 400, body: { code: 'bad_state', error: 'This connection link is expired, invalid, or already used. Start again.' } };
  // A consumed state cannot be replayed, even if the provider callback is retried.
  const appId = process.env.META_APP_ID ?? '';
  const appSecret = process.env.META_APP_SECRET ?? '';
  const appUrl = (process.env.APP_URL ?? '').replace(/\/+$/, '');
  // What this connection actually asked for: the full list, minus anything Meta refused on the way
  // here. The row records the truth, so a screen can say which feature is missing instead of failing.
  const granted = REQUIRED_SCOPES.filter((scope) => !parsed.dropped.includes(scope));
  const short = await exchangeCodeForToken(appId, appSecret, `${appUrl}/api/social/oauth`, code, fetcher);
  if (!short.ok || !short.data?.access_token) {
    return { status: 400, body: { code: 'code_refused', error: short.error ?? 'Meta refused the code.' } };
  }
  const long = await exchangeLongLivedToken(appId, appSecret, short.data.access_token, fetcher);
  const userToken = long.data?.access_token ?? short.data.access_token;
  const expiresAt = long.data?.expires_in ? new Date(Date.now() + long.data.expires_in * 1000) : null;
  const pages = await listManagedPages(userToken, fetcher);
  if (!pages.ok || !pages.data?.data?.length) {
    return {
      status: 400,
      body: { code: 'no_pages', error: pages.error ?? 'This Facebook login administers no page.' },
    };
  }
  const pool = getDbPool();
  const connected: string[] = [];
  for (const page of pages.data.data) {
    const pageToken = page.access_token ?? userToken;
    const sealed = sealSecret(pageToken);
    const pageRow = await pool.query<{ id: string }>(
      `insert into crm.social_accounts
         (id, workspace_id, platform, external_id, display_name, status, token_ciphertext, token_expires_at,
          scopes, connected_at, last_checked_at)
       values ($1, $2, 'facebook_page', $3, $4, 'connected', $5, $6, $7, now(), now())
       on conflict (workspace_id, platform, external_id) where external_id is not null
       do update set token_ciphertext = excluded.token_ciphertext, token_expires_at = excluded.token_expires_at,
                     status = 'connected', display_name = excluded.display_name,
                     connected_at = coalesce(crm.social_accounts.connected_at, now()), updated_at = now()
       returning id`,
      [randomUUID(), parsed.workspaceId, page.id, page.name ?? null, sealed, expiresAt, granted],
    );
    connected.push(pageRow.rows[0].id);
    if (page.instagram_business_account?.id) {
      const ig = page.instagram_business_account;
      await pool.query(
        `insert into crm.social_accounts
           (id, workspace_id, platform, external_id, page_id, display_name, status, token_ciphertext,
            token_expires_at, scopes, connected_at, last_checked_at)
         values ($1, $2, 'instagram_business', $3, $4, $5, 'connected', $6, $7, $8, now(), now())
         on conflict (workspace_id, platform, external_id) where external_id is not null
         do update set page_id = excluded.page_id, token_ciphertext = excluded.token_ciphertext,
                       token_expires_at = excluded.token_expires_at, status = 'connected',
                       display_name = excluded.display_name, updated_at = now()`,
        [randomUUID(), parsed.workspaceId, ig.id, page.id, ig.username ?? page.name ?? null, sealed, expiresAt, granted],
      );
    }
  }
  return { status: 200, body: { connected, pages: pages.data.data.length } };
}
