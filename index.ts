import * as crypto from 'node:crypto';

export type DecryptedToken =
  & DecryptedTokenBase
  & DecryptedTokenEmail
  & DecryptedTokenIp;

type DecryptedTokenBase = {
  /**
   * From `0` to `9` how likely the request was launched by a scripting or automated tool -- not a
   * human. Modern automated browsers are only detected when calling the endpoint from Truesign's
   * `<script>` or using the Botwall.
   *
   * Currently only 3 possible values are returned:
   * - `0`: definitely a human
   * - `7`: very probably a bot, but on rare occasions humans with altered browser configurations can fall into this
   *        category
   * - `9`: definitely a bot
   */
  bot: number;
  /**
   * From `0` to `9` how likely your visitor is using IP anonymizers like a VPN, proxy or the Tor network.
   *
   * Currently only 3 possible values are returned:
   * - `0`: definitely not using an IP anonymizer
   * - `7`: very probably using an IP anonymizer, but some exotic network configurations can fall into this category
   * - `9`: definitely using an IP anonymizer
   */
  anonymizer: number;
  /**
   * Number in range (0 -- 2^53). A cluster is a distributed attack triggered by a single actor, manifested by a
   * persisting volume of suspicious requests.
   *
   * Truesign can detect and unequivocally link different requests to a single cluster. This field is `0` when the
   * request doesn't belong to a cluster.
   */
  clusterId: number;

  // identifiers
  /**
   * Number in range (0 -- 2^53). Each token contains a different value.
   *
   * Avoid visitors reusing tokens by keeping track of the `requestId`s received in the last N minutes.
   */
  requestId: number,
  /**
   * The token creation time as Unix epoch with millisecond resolution.
   *
   * Avoid visitors reusing tokens by rejecting timestamps older than N minutes.
   */
  timestamp: number,
  /**
   * [ISO 3166-1 alpha-2](https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2) country codes, plus:
   * - `XK` as an internationally agreed temporary code for Kosovo.
   * - `unknown` in case the country cannot be determined from the IP.
   */
  country: string,
  /**
   * The string you sent on the `meta` parameter when making the request. The field is not present when you don't send a
   * `meta` value.
   *
   * Maximum 80 characters.
   *
   * Examples of useful contents are CSRF/one-time tokens, identifiers for your own rate-limiting logic, etc...
   */
  meta?: string,
};

/**
 * Only added if an email or domain was passed on the request.
 */
type DecryptedTokenEmail =
  | {
    /**
     * The email or email domain you passed for Truesign to verify on this request.
     */
    email: string,
    /**
     * `true` if the email belongs to a temporary email service.
     */
    disposable: boolean,
    /**
     * `true` if the domain doesn't provide mail services, or (if doing deep email validation) the email address doesn't
     * exist on this email service.
     */
    notDeliverable: boolean,
    /**
     * Only present when the email domain doesn't exist but it resembles an existing email service. In that case, it
     * contains the correct domain name.
     *
     * For example if the user inputs "gmai.com" the token will contain `"typo": "gmail.com"`.
     *
     * _(This behavior is not documented on Truesign's official documentation, but happens in practice.)_ Unlike what
     * the docs say, when the email domain is valid or there are no typos, this field is present but `null`. To match
     * this undocumented behavior, this field is typed as `string | null` instead of just `string` but also as `?` which
     * is the officially-documented behavior.
     */
    typo?: string | null,
  }
  | {
    email?: never,
    disposable?: never,
    notDeliverable?: never,
    typo?: never,
  };

/** Your user's IP. */
type DecryptedTokenIp =
  | {
    /** Your user's IPv4. */
    ipv4: string;
  }
  | {
    /**
     * Your user's IPv6 in expanded format.
     */
    ipv6: string;
  };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Generates a function that extracts the Truesign token from a query string param.
 *
 * @param queryParam Query param name where the token is expected to be found (case-sensitive)
 * @returns A function that extracts the token from the request
 */
export function extractTruesignTokenFromQuery(
  queryParam: string,
): ExtractTokenFunction {
  return (req: FastifyRequest) => {
    if (!isRecord(req.query)) {
      return null;
    }

    const tsToken = req.query[queryParam];
    if (typeof tsToken !== 'string' || !tsToken) {
      return null;
    }

    return tsToken;
  };
}

/**
 * Generates a function that extracts the Truesign token from a header.
 *
 * @param headerName Header name where the token is expected to be found (case-insensitive)
 * @returns A function that extracts the token from the request
 */
export function extractTruesignTokenFromHeader(
  headerName: string,
): ExtractTokenFunction {
  const headerNameLower = headerName.toLowerCase();

  return (req: FastifyRequest) => {
    const tsToken = req.headers[headerNameLower];
    // This explicitly excludes string[] because we wouldn't be sure _which_ of the headers to use
    if (typeof tsToken !== 'string' || !tsToken) {
      return null;
    }

    return tsToken;
  };
}

type ExtractTrueSignTokenOptions = {
  queryParam?: string;
  headerName?: string;
};

const DEFAULT_EXTRACT_QUERY_PARAM = 'ts-token';
const DEFAULT_EXTRACT_HEADER_NAME = 'x-ts-token';

/**
 * Default Truesign token extraction function.
 *
 * Extracts the Truesign token from either a query parameter or a header.
 *
 * @param queryParam Query param name where the token is expected to be found (case-sensitive)
 * @param headerName Header name where the token is expected to be found (case-insensitive)
 * @returns A function that extracts the token from the request
 */
export function extractTrueSignToken(options: ExtractTrueSignTokenOptions = {}): ExtractTokenFunction {
  const {
    queryParam = DEFAULT_EXTRACT_QUERY_PARAM,
    headerName = DEFAULT_EXTRACT_HEADER_NAME,
  } = options;

  const extractFromQuery = extractTruesignTokenFromQuery(queryParam);
  const extractFromHeader = extractTruesignTokenFromHeader(headerName);

  return (req: FastifyRequest) => {
    return extractFromQuery(req) ?? extractFromHeader(req);
  };
}

/**
 * Encryption keys of the Truesign rules (endpoints) whose tokens are accepted, as listed in your
 * [Truesign dashboard](https://my.truesign.ai/dashboard#endpoints).
 *
 * Truesign encrypts tokens with AES-256-GCM. Rules that existed before it moved to that encryption keep issuing
 * AES-256-CBC tokens, and a token does not say which kind it is. A service whose clients ask rules of both kinds for
 * tokens therefore needs one key of each.
 */
export type TruesignEncryptionKeys = {
  /**
   * Key of the rule that issues AES-256-GCM tokens: the base64 of 32 bytes (44 characters).
   */
  gcm: string;
  /**
   * Key of the rule that issues legacy AES-256-CBC tokens (32 characters).
   *
   * Only needed while some of your clients still ask such a rule for tokens. Leave it out once all of them ask a rule
   * that issues AES-256-GCM tokens.
   */
  legacyCbc?: string;
};

const AES_256_KEY_BYTES = 32;
// Layout of an AES-256-GCM token once its base64 is decoded: IV, encrypted message, authentication tag
const GCM_IV_BYTES = 12;
const GCM_AUTH_TAG_BYTES = 12;
// A legacy token starts with its IV as plain characters, followed by the encrypted message in base64
const LEGACY_CBC_IV_CHARS = 16;

/**
 * Checks that each key can be a key of its kind.
 *
 * Done once, when the hook is created, so that a mistyped key, or the two keys swapped, stops the service at start-up
 * instead of answering 401 to every request.
 *
 * @throws {Error} Naming the key that is missing or malformed. The message never contains the key.
 */
function assertValidEncryptionKeys(encryptionKeys: TruesignEncryptionKeys | undefined): void {
  if (!encryptionKeys?.gcm) {
    throw new Error('`encryptionKeys.gcm` is required when `allowUnauthenticated` is false');
  }

  if (Buffer.from(encryptionKeys.gcm, 'base64').length !== AES_256_KEY_BYTES) {
    throw new Error('`encryptionKeys.gcm` must be the base64 of 32 bytes (44 characters)');
  }

  if (
    encryptionKeys.legacyCbc !== undefined
    && Buffer.byteLength(encryptionKeys.legacyCbc) !== AES_256_KEY_BYTES
  ) {
    throw new Error('`encryptionKeys.legacyCbc` must be 32 characters long');
  }
}

/**
 * Parses the text of a decrypted token.
 *
 * @returns The token, or `null` when the text is JSON but not an object
 * @throws {SyntaxError} When the text is not JSON
 */
function parseTokenPayload(decryptedTxt: string): DecryptedToken | null {
  const payload: unknown = JSON.parse(decryptedTxt);

  // Here we assume that a decrypted object conforms to DecryptedToken, which should be true since only Truesign could
  // have generated it. Anything else `JSON.parse` accepts (`null`, a number...) is refused, because the code that
  // receives the token reads its fields.
  return isRecord(payload) ? (payload as DecryptedToken) : null;
}

/**
 * Decrypts an AES-256-GCM token.
 *
 * @see https://docs.truesign.ai/#decrypting
 * @returns The token, or `null` if it is not a token encrypted with this key
 */
function decryptGcmToken(key: string, token: string): DecryptedToken | null {
  try {
    const data = Buffer.from(token, 'base64');
    if (data.length < GCM_IV_BYTES + GCM_AUTH_TAG_BYTES) {
      return null;
    }

    const iv = data.subarray(0, GCM_IV_BYTES);
    const encryptedMsg = data.subarray(GCM_IV_BYTES, data.length - GCM_AUTH_TAG_BYTES);
    const authTag = data.subarray(data.length - GCM_AUTH_TAG_BYTES);

    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      Buffer.from(key, 'base64'),
      iv,
      { authTagLength: GCM_AUTH_TAG_BYTES },
    );
    decipher.setAuthTag(authTag);
    const decryptedTxt = Buffer.concat([decipher.update(encryptedMsg), decipher.final()]).toString('utf8');

    return parseTokenPayload(decryptedTxt);
  } catch {
    // Tokens are user-controlled input, so decryption can fail for many reasons (a token of the other kind, a wrong
    // key, a tampered token, invalid json...). None of them should break the request flow.
    return null;
  }
}

/**
 * Decrypts a legacy AES-256-CBC token.
 *
 * @returns The token, or `null` if it is not a token encrypted with this key
 */
function decryptLegacyCbcToken(key: string, token: string): DecryptedToken | null {
  if (token.length < LEGACY_CBC_IV_CHARS) {
    return null;
  }

  try {
    const iv = token.substring(0, LEGACY_CBC_IV_CHARS);
    const encryptedMsg = token.substring(LEGACY_CBC_IV_CHARS);
    const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
    let decryptedTxt = decipher.update(encryptedMsg, 'base64', 'utf8');
    decryptedTxt += decipher.final('utf8');

    return parseTokenPayload(decryptedTxt);
  } catch {
    // Same as for AES-256-GCM tokens: user-controlled input must not break the request flow.
    return null;
  }
}

/**
 * Decrypts a token with the key of its kind and returns a JSON with the decrypted info.
 *
 * If the token is invalid or no key decrypts it, it returns `null`.
 *
 * @see https://docs.truesign.ai/#decrypting
 * @param encryptionKeys Keys of the rules whose tokens are accepted
 * @param token string
 * @returns DecryptedToken or `null` if decryption failed
 */
export function decryptTruesignToken(encryptionKeys: TruesignEncryptionKeys, token: string): DecryptedToken | null {
  // AES-256-GCM goes first: a token does not say which kind it is, and only GCM can tell for certain that a token is
  // not its own (its authentication tag fails). CBC has no such check, so it only gets what GCM has refused.
  const decryptedToken = decryptGcmToken(encryptionKeys.gcm, token)
    ?? (encryptionKeys.legacyCbc === undefined ? null : decryptLegacyCbcToken(encryptionKeys.legacyCbc, token));

  if (decryptedToken === null) {
    // Logged for debugging purposes: it tells a misconfigured key (every token fails) from the odd forged token.
    console.warn('Truesign token rejected: no configured encryption key decrypts it');
  }

  return decryptedToken;
}

export type ShouldAcceptTokenFunction<AdditionalConfig extends Record<string, unknown> = {}> = (
  decryptedToken: DecryptedToken,
  options: TruesignHookConfig<AdditionalConfig>,
) => boolean;

export type ExtractTokenFunction = (
  req: FastifyRequest,
) => string | null;

export type DecryptTokenFunction = (
  encryptionKeys: TruesignEncryptionKeys,
  token: string,
) => DecryptedToken | null;

/**
 * Configuration object for the Truesign Fastify hook.
 *
 * {@link Additional} can be used to extend the config with custom properties.
 */
export type TruesignHookConfig<Additional extends Record<string, unknown> = {}> =
  & {
    /**
     * Token encryption keys, as listed in your [Truesign dashboard](https://my.truesign.ai/dashboard#endpoints).
     *
     * Checked when the hook is created, unless `allowUnauthenticated` is `true`.
     */
    encryptionKeys: TruesignEncryptionKeys;
    /**
     * If `true`, the hook will allow all requests, completely bypassing the hook.
     */
    allowUnauthenticated?: boolean;
    /**
     * A function that receives the decrypted token and returns whether the token should be accepted.
     *
     * It receives the decrypted token and the full config object as parameters, so you can use other config values in
     * your logic.
     *
     * @default `() => true`
     */
    shouldAcceptToken?: ShouldAcceptTokenFunction<Additional>;
    /**
     * Function that extracts the token from the {@link FastifyRequest}.
     *
     * @default
     * ```
     * extractTrueSignToken({
     *   queryParam: 'ts-token',
     *   headerName: 'x-ts-token',
     * })
     * ```
     */
    extractToken?: ExtractTokenFunction;
    /**
     * The key where the decrypted token is injected in {@link FastifyRequest} for later middlewares or route handler.
     *
     * @default 'ts-token'
     */
    injectInto?: string;
    /**
     * Custom decrypt function.
     *
     * @default decryptTruesignToken
     */
    decryptFunction?: DecryptTokenFunction;
  }
  & Additional;

/**
 * Returns a Fastify hook that validates Truesign tokens and injects the decrypted token in the request.
 *
 * @param config TruesignHookConfig
 * @returns Fastify hook function
 * @throws {Error} If `allowUnauthenticated` is not `true` and a key of `encryptionKeys` is missing or malformed
 */
export function getTruesignHook<AdditionalConfig extends Record<string, unknown> = {}>(
  config: TruesignHookConfig<AdditionalConfig>
): (req: FastifyRequest, res: FastifyReply, next: HookHandlerDoneFunction) => void {
  if (config.allowUnauthenticated) {
    return (_req, _res, next) => {
      next();
    };
  }

  assertValidEncryptionKeys(config.encryptionKeys);

  const shouldAcceptToken = config.shouldAcceptToken ?? (() => true);
  const extractToken = config.extractToken ?? extractTrueSignToken();
  const decryptFunction = config.decryptFunction ?? decryptTruesignToken;
  const injectInto = config.injectInto || 'ts-token';

  return (req, res, next) => {
    try {
      if (!isRecord(req.query)) {
        throw new Error('`req.query` is not a record');
      }

      const tsToken = extractToken(req);
      if (typeof tsToken !== 'string' || !tsToken) {
        return res.code(401).send();
      }

      const decryptedToken = decryptFunction(config.encryptionKeys, tsToken);
      if (decryptedToken === null || !shouldAcceptToken(decryptedToken, config)) {
        return res.code(401).send();
      }

      // @todo Figure out a better way to inject this in the request without type casting
      //       It's not clear how decorator typing works inside hooks
      (req as unknown as Record<string, unknown>)[injectInto] = decryptedToken;
      next();
    } catch (error) {
      console.error(error);
      return res.code(401).send();
    }
  };
};
