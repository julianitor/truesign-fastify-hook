/// <reference types="./fastify.d.ts" />

import * as crypto from 'node:crypto';
import {
  type DecryptedToken,
  type TruesignEncryptionKeys,
  decryptTruesignToken,
  extractTruesignTokenFromHeader,
  extractTruesignTokenFromQuery,
  getTruesignHook,
  TruesignHookConfig,
} from './index';

// Dummy keys in the format of each kind: the base64 of 32 bytes, and 32 characters
const KEYS = {
  gcm: Buffer.alloc(32, 7).toString('base64'),
  legacyCbc: 'k'.repeat(32),
} satisfies TruesignEncryptionKeys;

const OTHER_KEYS = {
  gcm: Buffer.alloc(32, 9).toString('base64'),
  legacyCbc: 'x'.repeat(32),
} satisfies TruesignEncryptionKeys;

const TOKEN_CONTENT = {
  bot: 0,
  anonymizer: 0,
  clusterId: 0,
  requestId: 123456789,
  timestamp: 1766000000000,
  country: 'ES',
  ipv4: '203.0.113.7',
} satisfies DecryptedToken;

/**
 * Encrypts as a Truesign rule that issues AES-256-GCM tokens does: the base64 of IV, encrypted message and
 * authentication tag (12 bytes each for IV and tag).
 */
function encryptGcmToken(key: string, content: unknown): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(key, 'base64'), iv, { authTagLength: 12 });
  const encryptedMsg = Buffer.concat([cipher.update(JSON.stringify(content), 'utf8'), cipher.final()]);

  return Buffer.concat([iv, encryptedMsg, cipher.getAuthTag()]).toString('base64');
}

/**
 * Encrypts as a legacy Truesign rule does: 16 characters of IV followed by the encrypted message in base64.
 */
function encryptLegacyCbcToken(key: string, content: unknown): string {
  const iv = crypto.randomBytes(8).toString('hex');
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);

  return iv + cipher.update(JSON.stringify(content), 'utf8', 'base64') + cipher.final('base64');
}

function makeMockFastifyRequest(
  {
    headers = {},
    query = {},
  }: {
    headers?: FastifyRequest['headers'];
    query?: FastifyRequest['query'];
  } = {},
): FastifyRequest {
  return {
    headers,
    query,
  } as unknown as FastifyRequest;
}

function makeMockFastifyReply(): FastifyReply {
  const mockReply = {
    code: jest.fn((): FastifyReply => mockReply),
    send: jest.fn(),
  };

  return mockReply;
}

describe('`encryptionKeys`', () => {
  test('Not allowing an empty AES-256-GCM key', () => {
    const config: TruesignHookConfig = {
      shouldAcceptToken: () => false,
      encryptionKeys: { gcm: '' },
    }
    expect(() => getTruesignHook(config))
      .toThrow('`encryptionKeys.gcm` is required when `allowUnauthenticated` is false');
  });

  test('Not allowing a legacy key in place of the AES-256-GCM one', () => {
    const config: TruesignHookConfig = {
      encryptionKeys: { gcm: KEYS.legacyCbc },
    }
    expect(() => getTruesignHook(config))
      .toThrow('`encryptionKeys.gcm` must be the base64 of 32 bytes (44 characters)');
  });

  test('Not allowing an AES-256-GCM key in place of the legacy one', () => {
    const config: TruesignHookConfig = {
      encryptionKeys: { gcm: KEYS.gcm, legacyCbc: KEYS.gcm },
    }
    expect(() => getTruesignHook(config))
      .toThrow('`encryptionKeys.legacyCbc` must be 32 characters long');
  });

  test('Allowing the AES-256-GCM key alone', () => {
    const config: TruesignHookConfig = {
      encryptionKeys: { gcm: KEYS.gcm },
    }
    expect(() => getTruesignHook(config)).not.toThrow();
  });

  test('Allowing empty if unauthenticated are allowed', () => {
    const config: TruesignHookConfig = {
      allowUnauthenticated: true,
      shouldAcceptToken: () => false,
      encryptionKeys: { gcm: '' },
    }
    expect(() => getTruesignHook(config)).not.toThrow();
  });
});

describe('Token decryption', () => {
  let spyWarn: jest.SpyInstance;

  beforeEach(() => {
    spyWarn = jest.spyOn(console, 'warn').mockImplementation(() => { });
  });

  afterEach(() => {
    spyWarn.mockRestore();
  });

  test('Decrypting an AES-256-GCM token', () => {
    const token = encryptGcmToken(KEYS.gcm, TOKEN_CONTENT);

    expect(decryptTruesignToken(KEYS, token)).toEqual(TOKEN_CONTENT);
    expect(spyWarn).not.toBeCalled();
  });

  test('Decrypting a legacy token, without warning about it not being an AES-256-GCM one', () => {
    const token = encryptLegacyCbcToken(KEYS.legacyCbc, TOKEN_CONTENT);

    expect(decryptTruesignToken(KEYS, token)).toEqual(TOKEN_CONTENT);
    expect(spyWarn).not.toBeCalled();
  });

  test('Rejecting a legacy token when there is no legacy key', () => {
    const token = encryptLegacyCbcToken(KEYS.legacyCbc, TOKEN_CONTENT);

    expect(decryptTruesignToken({ gcm: KEYS.gcm }, token)).toBeNull();
  });

  test.each([
    ['GCM', encryptGcmToken(OTHER_KEYS.gcm, TOKEN_CONTENT)],
    ['legacy', encryptLegacyCbcToken(OTHER_KEYS.legacyCbc, TOKEN_CONTENT)],
  ])('Rejecting a %s token encrypted with another key', (_kind, token) => {
    expect(decryptTruesignToken(KEYS, token)).toBeNull();
  });

  test('Rejecting an AES-256-GCM token that was tampered with', () => {
    const data = Buffer.from(encryptGcmToken(KEYS.gcm, TOKEN_CONTENT), 'base64');
    // Flips one bit of the encrypted message, past the 12 bytes of IV
    data[12] ^= 1;

    expect(decryptTruesignToken(KEYS, data.toString('base64'))).toBeNull();
  });

  test.each([
    ['empty', ''],
    ['too short', 'jarl'],
    ['not encrypted', 'this-token-was-never-encrypted-by-anyone'],
  ])('Rejecting a token that is %s', (_description, token) => {
    expect(decryptTruesignToken(KEYS, token)).toBeNull();
  });

  test.each([
    ['GCM', encryptGcmToken(KEYS.gcm, 42)],
    ['legacy', encryptLegacyCbcToken(KEYS.legacyCbc, null)],
  ])('Rejecting a %s token whose content is not an object', (_kind, token) => {
    expect(decryptTruesignToken(KEYS, token)).toBeNull();
  });

  test('Warning once about a rejected token, without logging it', () => {
    const token = encryptGcmToken(OTHER_KEYS.gcm, TOKEN_CONTENT);

    decryptTruesignToken(KEYS, token);

    expect(spyWarn).toBeCalledTimes(1);
    expect(JSON.stringify(spyWarn.mock.calls)).not.toContain(token);
  });
});

describe('Successful authentication', () => {
  test('By query param', () => {
    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
      decryptFunction: () => ({} as unknown as DecryptedToken),
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest({
      query: {
        'ts-token': 'jarl',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).not.toBeCalled();
    expect(mockNext).toBeCalledWith();
  });

  test('By header', () => {
    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
      decryptFunction: () => ({} as unknown as DecryptedToken),
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest({
      headers: {
        'x-ts-token': 'jarl',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).not.toBeCalled();
    expect(mockNext).toBeCalledWith();
  });
});

describe('Successful authentication with real tokens', () => {
  test.each([
    ['GCM', encryptGcmToken(KEYS.gcm, TOKEN_CONTENT)],
    ['legacy', encryptLegacyCbcToken(KEYS.legacyCbc, TOKEN_CONTENT)],
  ])('Injecting the content of a %s token in the request', (_kind, token) => {
    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest({
      headers: {
        'x-ts-token': token,
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).not.toBeCalled();
    expect(mockNext).toBeCalledWith();
    expect((mockRequest as unknown as Record<string, unknown>)['ts-token']).toEqual(TOKEN_CONTENT);
  });
});

describe('Failed authentication (401)', () => {
  test('If the token is not provided', () => {
    const config: TruesignHookConfig = {
      shouldAcceptToken: () => false,
      encryptionKeys: KEYS,
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest();

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).toBeCalledWith(401);
    expect(mockNext).not.toBeCalled();
  });

  test('If the token could not be decrypted', () => {
    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
      decryptFunction: () => null,
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest({
      query: {
        'ts-token': 'this-token-will-not-decrypt',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).toBeCalledWith(401);
    expect(mockNext).not.toBeCalled();
  });

  test('If `shouldAcceptToken` resolves to false', () => {
    const config: TruesignHookConfig = {
      shouldAcceptToken: () => false,
      encryptionKeys: KEYS,
      decryptFunction: () => ({} as unknown as DecryptedToken),
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest({
      query: {
        'ts-token': 'jarl',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).toBeCalledWith(401);
    expect(mockNext).not.toBeCalled();
  });
});

describe('Token extraction', () => {
  test('Extracting from query param', () => {
    const decryptMock = jest.fn(() => ({} as unknown as DecryptedToken));

    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
      decryptFunction: decryptMock,
    };

    const mockReply = makeMockFastifyReply();
    const mockRequest = makeMockFastifyRequest({
      query: {
        'ts-token': 'FAKE_TS_TOKEN',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, () => { });

    expect(decryptMock).toBeCalledWith(KEYS, 'FAKE_TS_TOKEN');
  });

  test('Extracting from header', () => {
    const decryptMock = jest.fn(() => ({} as unknown as DecryptedToken));

    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
      decryptFunction: decryptMock,
    };

    const mockReply = makeMockFastifyReply();
    const mockRequest = makeMockFastifyRequest({
      headers: {
        'x-ts-token': 'FAKE_TS_TOKEN',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, () => { });

    expect(decryptMock).toBeCalledWith(KEYS, 'FAKE_TS_TOKEN');
  });

  test('Preferring query param over header', () => {
    const decryptMock = jest.fn(() => ({} as unknown as DecryptedToken));

    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
      decryptFunction: decryptMock,
    };

    const mockReply = makeMockFastifyReply();
    const mockRequest = makeMockFastifyRequest({
      query: {
        'ts-token': 'FAKE_TS_TOKEN_FROM_QUERY',
      },
      headers: {
        'x-ts-token': 'FAKE_TS_TOKEN_FROM_HEADER',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, () => { });

    expect(decryptMock).toBeCalledWith(KEYS, 'FAKE_TS_TOKEN_FROM_QUERY');
  });

  test('Custom query param', () => {
    const decryptMock = jest.fn(() => ({} as unknown as DecryptedToken));

    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
      extractToken: extractTruesignTokenFromQuery('ts-token-test-param'),
      decryptFunction: decryptMock,
    };

    const mockReply = makeMockFastifyReply();
    const mockRequest = makeMockFastifyRequest({
      query: {
        'ts-token-test-param': 'FAKE_CUSTOM_TS_TOKEN',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, () => { });

    expect(decryptMock).toBeCalledWith(KEYS, 'FAKE_CUSTOM_TS_TOKEN');
  });

  test('Custom header', () => {
    const decryptMock = jest.fn(() => ({} as unknown as DecryptedToken));

    const config: TruesignHookConfig = {
      encryptionKeys: KEYS,
      extractToken: extractTruesignTokenFromHeader('x-ts-token-test-header'),
      decryptFunction: decryptMock,
    };

    const mockReply = makeMockFastifyReply();
    const mockRequest = makeMockFastifyRequest({
      headers: {
        'x-ts-token-test-header': 'FAKE_CUSTOM_TS_TOKEN',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, () => { });

    expect(decryptMock).toBeCalledWith(KEYS, 'FAKE_CUSTOM_TS_TOKEN');
  });
});

describe('`allowUnauthenticated`', () => {
  test('Token not provided', () => {
    const config: TruesignHookConfig = {
      allowUnauthenticated: true,
      encryptionKeys: KEYS,
      decryptFunction: () => ({} as unknown as DecryptedToken),
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest();

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).not.toBeCalled();
    expect(mockNext).toBeCalledWith();
  });

  test('Token failed to decrypt', () => {
    const config: TruesignHookConfig = {
      allowUnauthenticated: true,
      encryptionKeys: { gcm: '' },
      decryptFunction: () => null
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest({
      query: {
        'ts-token': '123',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).not.toBeCalled();
    expect(mockNext).toBeCalledWith();
  });

  test('Token not accepted by `shouldAcceptToken`', () => {
    const config: TruesignHookConfig = {
      allowUnauthenticated: true,
      shouldAcceptToken: () => false,
      encryptionKeys: KEYS,
      decryptFunction: () => ({} as unknown as DecryptedToken),
    }
    const mockNext = jest.fn();
    const mockReply = makeMockFastifyReply();
    const spyCode = jest.spyOn(mockReply, 'code');
    const mockRequest = makeMockFastifyRequest({
      query: {
        'ts-token': 'jarl',
      },
    });

    const hook = getTruesignHook(config);
    hook(mockRequest, mockReply, mockNext);
    expect(spyCode).not.toBeCalled();
    expect(mockNext).toBeCalledWith();
  });
});
