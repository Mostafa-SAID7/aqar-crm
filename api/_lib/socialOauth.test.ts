import { afterEach, describe, expect, it } from 'vitest';
import { createHmac } from 'node:crypto';
import { handleMetaOauth } from './socialWebhooks';
import { completeOAuth, consumeOAuthState, oauthRetryUrl, readOAuthState, registerOAuthState, refusedScopes, signOAuthState, type OAuthStateStore } from './socialAccounts';
import { REQUIRED_SCOPES, adsRequested } from './socialGraph';

/**
 * The OAuth return route is a person in a browser, not a caller reading JSON. A refusal has to land
 * back inside the app with its code, where the screen can say it in Arabic; only a missing APP_URL
 * leaves it as JSON, because then there is nowhere to send him.
 */
describe('the Meta OAuth return route', () => {
  const KEYS = ['APP_URL', 'META_APP_ID', 'META_APP_SECRET', 'ASSISTANT_ENCRYPTION_KEY'] as const;
  const saved: Record<string, string | undefined> = {};

  const keep = () => {
    for (const key of KEYS) saved[key] = process.env[key];
  };
  const restore = () => {
    for (const key of KEYS) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  };
  keep();
  afterEach(restore);

  it('sends a cancelled grant back into the app with its own code', async () => {
    process.env.APP_URL = 'https://aqar-crm-pink.vercel.app';
    const result = await handleMetaOauth({ error: 'access_denied', error_description: 'Permissions error' });
    expect(result.status).toBe(400);
    expect(result.redirectTo).toBe('https://aqar-crm-pink.vercel.app/social?oauth_error=oauth_cancelled');
  });

  it('sends a refusal Meta reported another way back as meta_error', async () => {
    process.env.APP_URL = 'https://aqar-crm-pink.vercel.app';
    const result = await handleMetaOauth({ error: 'invalid_scopes', error_description: 'Invalid Scopes: pages_manage_posts' });
    expect(result.redirectTo).toBe('https://aqar-crm-pink.vercel.app/social?oauth_error=meta_error');
    expect((result.body as { code: string }).code).toBe('meta_error');
  });

  it('sends a return with no code back with its own code', async () => {
    process.env.APP_URL = 'https://example.test/';
    const result = await handleMetaOauth({});
    expect(result.redirectTo).toBe('https://example.test/social?oauth_error=missing');
  });

  it('sends a forged state back with bad_state', async () => {
    process.env.APP_URL = 'https://example.test';
    process.env.META_APP_SECRET = 'secret';
    const result = await handleMetaOauth({ code: 'code', state: 'forged' });
    expect(result.redirectTo).toBe('https://example.test/social?oauth_error=bad_state');
  });

  it('keeps answering JSON when APP_URL is not set, rather than guessing a return address', async () => {
    delete process.env.APP_URL;
    const result = await handleMetaOauth({ error: 'access_denied' });
    expect(result.redirectTo).toBeUndefined();
    expect(result.status).toBe(400);
  });

  it('refuses before calling Meta when the encryption key is missing', async () => {
    process.env.META_APP_SECRET = 'secret';
    delete process.env.ASSISTANT_ENCRYPTION_KEY;
    const state = signOAuthState('workspace-1', 'account-1');
    expect(state).toBeTruthy();
    const result = await completeOAuth(state as string, 'code-1');
    expect(result.status).toBe(409);
    expect((result.body as { code: string }).code).toBe('no_encryption_key');
  });
});


describe('single-use signed OAuth state', () => {
  const previousSecret = process.env.META_APP_SECRET;
  afterEach(() => {
    if (previousSecret === undefined) delete process.env.META_APP_SECRET;
    else process.env.META_APP_SECRET = previousSecret;
  });

  it('stores only a SHA-256 hash and consumes the state exactly once', async () => {
    process.env.META_APP_SECRET = 'state-test-secret';
    const state = signOAuthState('workspace-1', 'account-1') as string;
    let consumed = false;
    const store: OAuthStateStore = {
      query: async (sql, params) => {
        if (sql.includes('insert into crm.social_oauth_states')) {
          expect(params[0]).not.toBe(state);
          expect(String(params[0])).toMatch(/^[a-f0-9]{64}$/);
          return { rowCount: 1 };
        }
        if (sql.includes('update crm.social_oauth_states')) {
          if (consumed) return { rowCount: 0 };
          consumed = true;
          expect(sql).toContain('consumed_at is null');
          expect(sql).toContain('expires_at > now()');
          return { rowCount: 1 };
        }
        return { rowCount: 0 };
      },
    };

    expect(await registerOAuthState(state, store)).toBe(true);
    expect(await consumeOAuthState(state, store)).toMatchObject({
      workspaceId: 'workspace-1', accountId: 'account-1', dropped: [],
    });
    expect(await consumeOAuthState(state, store)).toBeNull();
  });

  it('rejects a state issued in the future', () => {
    process.env.META_APP_SECRET = 'state-test-secret';
    const future = (Date.now() + 60_000).toString(36);
    const body = `workspace-1.account-1.${future}.-.${'12345678-1234-4234-8234-123456789abc'}`;
    const mac = createHmac('sha256', 'state-test-secret').update(body).digest('base64url');
    const state = `${Buffer.from(body, 'utf8').toString('base64url')}.${mac}`;
    expect(readOAuthState(state)).toBeNull();
  });
});

describe('the scopes the first connect asks for', () => {
  it('asks only for what the enabled use cases can grant', () => {
    expect(adsRequested()).toBe(false);
    expect(REQUIRED_SCOPES).not.toContain('ads_read');
    expect(REQUIRED_SCOPES).not.toContain('business_management');
    // The core the panels actually call, kept here so a future edit has to think about it.
    for (const scope of [
      'pages_show_list',
      'pages_read_engagement',
      'pages_manage_posts',
      'pages_manage_engagement',
      'instagram_basic',
      'instagram_content_publish',
      'instagram_manage_comments',
      'instagram_manage_messages',
      'instagram_manage_insights',
    ]) {
      expect(REQUIRED_SCOPES).toContain(scope);
    }
  });

  it('reads the scopes Meta named in an Invalid Scopes refusal', () => {
    expect(refusedScopes('Invalid Scopes: read_insights. This message is only shown to developers.')).toEqual([
      'read_insights',
    ]);
    expect(refusedScopes('Invalid Scopes: publish_video, read_insights.')).toEqual(['publish_video', 'read_insights']);
    // A scope this build no longer asks for is not ours to drop.
    expect(refusedScopes('Invalid Scopes: ads_read, business_management.')).toEqual([]);
    expect(refusedScopes('Permissions error')).toEqual([]);
    // A name we never asked for is not ours to drop.
    expect(refusedScopes('Invalid Scopes: instagram_manage_insights_extra.')).toEqual([]);
  });
});

describe('a refused scope does not kill the connection', () => {
  const KEYS = ['APP_URL', 'META_APP_ID', 'META_APP_SECRET'] as const;
  const saved: Record<string, string | undefined> = {};
  for (const key of KEYS) saved[key] = process.env[key];
  afterEach(() => {
    for (const key of KEYS) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  });

  const configure = () => {
    process.env.APP_URL = 'https://aqar-crm-pink.vercel.app';
    process.env.META_APP_ID = '2208878033355774';
    process.env.META_APP_SECRET = 'secret';
  };

  it('drops the named scope and asks again for the rest', () => {
    configure();
    const state = signOAuthState('workspace-1', 'account-1') as string;
    const url = oauthRetryUrl(state, 'Invalid Scopes: read_insights. This message is only shown to developers.');
    expect(url).toBeTruthy();
    const parsed = new URL(url as string);
    expect(parsed.hostname).toBe('www.facebook.com');
    const scopes = (parsed.searchParams.get('scope') ?? '').split(',');
    expect(scopes).not.toContain('read_insights');
    expect(scopes).toContain('pages_manage_posts');
    const nextState = parsed.searchParams.get('state') as string;
    expect(readOAuthState(nextState)?.dropped).toEqual(['read_insights']);
    expect(readOAuthState(nextState)?.workspaceId).toBe('workspace-1');
  });

  it('stops when Meta names nothing new, so a refusal cannot loop', () => {
    configure();
    const state = signOAuthState('workspace-1', 'account-1', ['read_insights']) as string;
    expect(oauthRetryUrl(state, 'Invalid Scopes: read_insights.')).toBeNull();
    expect(oauthRetryUrl(state, 'Permissions error')).toBeNull();
  });

  it('sends the browser back to the dialog and rotates the consumed state', async () => {
    configure();
    const state = signOAuthState('workspace-1', 'account-1') as string;
    const statements: string[] = [];
    const store: OAuthStateStore = {
      query: async (sql) => {
        statements.push(sql);
        return { rowCount: 1 };
      },
    };
    const result = await handleMetaOauth({
      error: 'invalid_scopes',
      error_description: 'Invalid Scopes: read_insights. This message is only shown to developers.',
      state,
    }, store);
    expect(result.redirectTo).toContain('/dialog/oauth');
    expect(result.redirectTo).not.toContain('read_insights');
    expect(statements.some(sql => sql.includes('update crm.social_oauth_states'))).toBe(true);
    expect(statements.some(sql => sql.includes('insert into crm.social_oauth_states'))).toBe(true);
  });
});
