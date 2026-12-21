<h1 align="center">Welcome to truesign-fastify-hook 👋</h1>
<p>
  <img alt="Version" src="https://img.shields.io/npm/v/truesign-fastify-hook?color=blue&cacheSeconds=2592000" />
  <a href="#" target="_blank">
    <img alt="License: ISC" src="https://img.shields.io/badge/License-ISC-yellow.svg" />
  </a>
  <a href="https://twitter.com/julipan37" target="_blank">
    <img alt="Twitter: julipan37" src="https://img.shields.io/twitter/follow/julipan37.svg?style=social" />
  </a>
</p>

This is a simple Fastify hook for handling requests with [Truesign](https://truesign.ai/) tokens on query string.

## Usage example
```js
import { getTruesignHook, TruesignHookConfig } from 'truesign-fastify-hook';

function shouldAcceptToken(
  decryptedToken: DecryptedToken, 
  config: TruesignHookConfig
): boolean {
  if (((Date.now() - decryptedToken.timestamp) / 1000) > config.tokenExpirationTimeSeconds) return false;
  return true;
}

const trueSignOptions: TruesignHookConfig = {
  shouldAcceptToken,
  encryptionKeys: {
    gcm: process.env.TRUESIGN_GCM_KEY,
    // only while some clients still ask a rule that issues legacy tokens
    legacyCbc: process.env.TRUESIGN_LEGACY_KEY,
  },
  allowUnauthenticated: false,
  // we can add more configuration so we have this available in shouldAcceptToekn function
  tokenExpirationTimeSeconds: 30,
};

// when dealing with routes
fastify.addHook('onRequest', getTruesignHook(trueSignOptions));

// or in each secured route
fastify.route({
  method: 'GET',
  url: '/',
  schema: { ... },
  onRequest: getTruesignHook(trueSignOptions),
  // or
  preValidation: getTruesignHook(trueSignOptions),
  // or others
});

```

The decrypted token interface is a copy from [Truesign docs](https://my.truesign.ai/docs).

## Encryption keys

Truesign encrypts tokens with AES-256-GCM (see [its docs](https://docs.truesign.ai/#decrypting)). Rules that existed before it moved to that encryption keep issuing AES-256-CBC tokens, and a token does not say which kind it is.

`encryptionKeys` takes one key per kind, as listed in your [Truesign dashboard](https://my.truesign.ai/dashboard#endpoints):

| Key | Rule it belongs to | Format |
| --- | --- | --- |
| `gcm` (required) | One that issues AES-256-GCM tokens | Base64 of 32 bytes (44 characters) |
| `legacyCbc` (optional) | One that issues legacy AES-256-CBC tokens | 32 characters |

With both keys the hook accepts tokens of both kinds, so your clients can move from a legacy rule to a new one gradually. Leave `legacyCbc` out once none of them asks a legacy rule for tokens.

The keys are checked when the hook is created: a missing or malformed key throws, unless `allowUnauthenticated` is `true`.

## Upgrading from 5.x

`encryptionKey` is replaced by `encryptionKeys`. The key you have been using is a legacy one, so it goes in `legacyCbc`:

```diff
- encryptionKey: process.env.TRUESIGN_KEY,
+ encryptionKeys: {
+   gcm: process.env.TRUESIGN_GCM_KEY,
+   legacyCbc: process.env.TRUESIGN_KEY,
+ },
```

`decryptTruesignToken` and a custom `decryptFunction` now receive that `encryptionKeys` object instead of a single key.

This is a simple package for a simple use case. If you want to extend it to more use cases, plese [contribute](./CONTRIBUTING.md)!

## Install

```sh
npm install
```

## Run tests

```sh
npm run test
```

## Author

👤 **Julian Toledo**

* Twitter: [@julipan37](https://twitter.com/julipan37)
* Github: [@julianitor](https://github.com/julianitor)

## Show your support

Give a ⭐️ if this project helped you!

***
_This README was generated with ❤️ by [readme-md-generator](https://github.com/kefranabg/readme-md-generator)_