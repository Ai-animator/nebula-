# NEBULA API — prototype

This is an isolated backend prototype on the `russian-infrastructure-prep` branch. It does not replace Firebase and is not connected to the live NEBULA website.

## Included

- Browser-side API adapter in `../client/nebula-api.js` for auth/session refresh, profiles, conversations and encrypted message envelopes. It is intentionally not imported by the production `index.html` yet.
- ECDH P-256 client identity helper. The private CryptoKey is stored in IndexedDB (not sent to the API); the public JWK and fingerprint are registered with the API.

- Fastify API with explicit CORS allowlist, security headers, request-size limit and rate limiting.
- PostgreSQL connection pool.
- Email/password registration using Argon2id.
- Email verification tokens (SMTP in production; optional development-only verification URL).
- Short-lived signed access tokens and rotating opaque refresh tokens in HttpOnly cookies.
- Authenticated self-profile read/update endpoints.
- Conversation membership model for direct messages, private groups and channels.
- Membership-checked message history and append-only encrypted AES-GCM envelope storage; sender identity is taken from the access token.
- Community management: rename, rotate invite codes, remove members, set member/admin roles, transfer ownership, and owner-only deletion.
- Legacy group/channel metadata, independently linked members, and encrypted room-message envelopes can be imported from Firestore. The room ciphertext is copied unchanged; the old PBKDF2 room code is retained only on each member's device and is never sent to or stored by the API.
- Encrypted attachment upload/download using short-lived S3-compatible presigned URLs. The browser encrypts file bytes before upload; PostgreSQL stores metadata only, and download requires active conversation membership.
- NOVA Stars ledger, promo redemption, gift inventory and gifting, plus a marketplace with the existing 13% platform commission rule. Promo codes are stored as HMAC hashes; every balance change is append-only and idempotent.
- Public profile lookup and an ECDH P-256 public-key registry; private keys are never uploaded.
- Allowlisted one-time import of a linked legacy Firebase public profile, including username reservation and conflict handling.
- Authenticated directory search and private saved NEBULA contacts. Phone-book contacts remain on the device and are never uploaded automatically.
- Secure legacy Firebase account linking: verifies Google-signed Firebase ID tokens, exact project issuer/audience and recent authentication, then reads the claimed Firestore profile with that same token and confirms its `uid` before recording a unique old-profile-ID mapping.
- Idempotent message writes and one-time room invite codes (only their hashes are stored).
- OpenAPI contract in `openapi.yaml`.
- Docker Compose stack for isolated local development.

## Not included yet

- No bulk migration of existing Firebase accounts, passwords, chats or media. The new one-account-at-a-time Firebase UID link proves control of an old account but does not import its data or transfer its Firebase password.
- The new API is a prototype and is not yet connected to the existing Firebase-based client. It stores opaque encrypted envelopes and supports public-key lookup, but secure key rotation/trust verification, legacy event compatibility, read receipts, typing, edits/deletes, reactions, calls, and room administration/ownership transfer are not implemented.
- No music upload, push, or WebRTC integration yet. Encrypted attachment transport now has a private S3-compatible storage API, but it is not configured or deployed.
- No production provider, domain, DNS, TLS, backups or deployment configured.

## Browser adapter integration (staging only)

The adapter is an ES module and can be imported from a staging page with `import { createNebulaApi, ensureEncryptionIdentity, deriveDirectMessageKey, encryptEnvelope, decryptEnvelope } from "./client/nebula-api.js"`. Create it with an HTTPS API origin, restore the HttpOnly refresh-cookie session, then call `me()` to obtain the API `publicId`. For a legacy account, after the user recently reauthenticates in the existing Firebase client, call `migrateLegacyAccount(api, firebaseUser, legacyUser)`. It obtains a fresh ID token, links the verified Firebase UID, imports only the allowlisted public profile fields, and adopts the old ECDH key pair if present. The Firebase ID token is sent only in the authenticated request body; never log or store it. The server requires `auth_time` within ten minutes, so `getIdToken(true)` alone is not a substitute for reauthentication. For a brand-new account, use `ensureEncryptionIdentity(api, publicId)`. Before enabling encrypted DMs, fetch the peer with `getUser(peerPublicId)`, compare/display the key fingerprint for trust verification, derive a direct-message key, and use `encryptEnvelope`/`decryptEnvelope` with `sendEnvelope`/`listMessages`.

Do not connect this adapter to the live `index.html` yet: the current client uses Firebase UIDs, legacy topic IDs, and a different event envelope. A staging identity mapping and compatibility/migration layer are required first. The ECDH key registry currently prevents silent key replacement; key rotation and multi-device key management are not implemented. Fingerprint display/comparison is a necessary trust step before treating the new key exchange as protected against a malicious API. For Firebase linking, set `FIREBASE_PROJECT_ID=nebula-59d6f` and `FIREBASE_WEB_API_KEY`; the route rejects stale ID tokens, requires recent reauthentication and confirms ownership of the exact old `profiles/{legacyProfileId}` document through Firestore before linking. The endpoint stores only the verified UID mapping; separate reviewed import processes are required for encrypted topic events, room messages, files, gifts and NOVA balances. The one-time profile import accepts only an explicit allowlist and never imports passwords, phone/email contact details, private keys or arbitrary account fields. Online groups/channels can be imported individually by a recently reauthenticated member using `POST /v1/migration/import-room`. The server verifies the caller's Firebase token and active membership document, confirms that the legacy owner is linked, and imports only members whose Firebase accounts are already linked. Unlinked members are skipped and can be added after they link and the import is repeated. The endpoint does not expose the old invite code or generate a public invite; the new owner can rotate an invite from the new API. Room messages are imported as unchanged AES-GCM envelopes after verifying each message's Firebase UID against the linked sender/profile mapping. The client must supply the original room code locally; the helper verifies that it matches the legacy room topic and stores it in IndexedDB under the new conversation ID. The exact legacy derivation remains PBKDF2-SHA-256, 100,000 iterations, salt `nebula-room`. The code is never sent to the server. Members who do not possess the old room code cannot decrypt the imported history. The DM import reads only encrypted envelopes from the old Firebase topic, verifies both sender UID/profile mappings, and stores the original AES-GCM envelope. Both accounts must be linked first. Local-only rooms, files/media, calls, reactions/read state, and other side-channel events are not yet imported. The contacts API stores only NEBULA user IDs explicitly selected by the user; browser/iPhone address-book data remains local unless a user chooses to add a NEBULA account manually. NOVA balances are not imported from the existing Cloudflare Worker: the new ledger starts empty until a separately reconciled migration is designed. `purchasedStars` remains zero until a payment provider is integrated; no payment route is exposed. Configure `NOVA_PROMO_PEPPER` with a separate random secret and `NOVA_ADMIN_PUBLIC_IDS` with approved API public IDs before enabling promo administration in production.

## Local development

### Option A — Docker Compose (quickest)

From the `server/` directory, run `docker compose -f compose.yaml up --build`. This starts a disposable local PostgreSQL database and the API on port 8080. Open `http://localhost:8080/health`. The development registration response includes a one-time verification link because SMTP is not configured.

The Compose file contains a deliberately weak local-only database password and development JWT secret. Never expose this stack to the internet or reuse these values for a hosted server. To reset the local test database, stop the stack and remove its `nebula_pgdata` volume; this permanently deletes only that local test data.

### Option B — install locally

1. Install Node.js 22+ and PostgreSQL.
2. Create an empty local database.
3. Copy `.env.example` to `.env` and set a random `AUTH_ACCESS_SECRET` (at least 32 bytes).
4. Apply `../database/schema.draft.sql`, then `migrations/002_auth.sql`, then `migrations/003_conversations.sql`, then `migrations/004_encryption_keys.sql`, then `migrations/005_legacy_identities.sql`, then `migrations/006_profiles_contacts.sql`, then `migrations/007_nova_economy.sql`, then `migrations/008_legacy_profile_binding.sql`, then `migrations/009_legacy_conversations.sql`, then `migrations/010_conversation_files.sql`.
5. Run `npm install`, then `npm run check`, then `npm run dev`.

The schema is a draft and is intended for a disposable test database only. Do not connect this prototype to the live Firebase data.

## Endpoints

- `GET /health`
- `POST /v1/auth/register` — `{ "email", "password", "displayName" }`
- `GET /v1/auth/verify-email#token=...` — serves a page that submits the fragment token in a POST body (keeps it out of access logs)
- `POST /v1/auth/verify-email` — `{ "token" }`
- `POST /v1/auth/login` — `{ "email", "password" }`
- `POST /v1/auth/refresh` — refresh cookie is HttpOnly
- `POST /v1/auth/logout`
- `GET /v1/me` — Bearer access token
- `PATCH /v1/me/profile` — Bearer access token; allowed fields: name, bio, avatar, color
- `POST /v1/migration/link-firebase` — link the current API account to a Firebase UID using a fresh Firebase ID token
- `GET /v1/migration/legacy-identities` — view linked legacy identities
- `POST /v1/me/profile/import-legacy` — import an allowlisted profile once after linking the Firebase identity
- `GET /v1/directory?q=...` — search public profiles by username or name
- `GET /v1/contacts`, `POST /v1/contacts`, `DELETE /v1/contacts/{publicId}` — private saved contacts
- `GET /v1/users/{publicId}` — limited public profile and registered ECDH public key
- `PUT /v1/me/encryption-key` — register the public ECDH P-256 key once; private key stays on the device
- `GET /v1/wallet`, `GET /v1/gifts` — NOVA wallet, history, inventory and catalog
- `POST /v1/redeem` — redeem one promo code once per account
- `POST /v1/gifts/purchase`, `POST /v1/gifts/send` — buy or transfer owned gifts
- `GET /v1/market`, `POST /v1/market/list`, `/buy`, `/cancel` — gift marketplace
- `GET /v1/profile/gifts?publicId=...` — public gift collection with hidden-item preferences
- `POST /v1/admin/promos`, `GET /v1/admin/dev-wallet` — server-side allowlisted admin operations
- `POST /v1/migration/import-dm` — import an old encrypted direct-message topic after both accounts have linked and recently reauthenticated with Firebase
- `POST /v1/migration/import-room` — import an old online group/channel, linked members, and verified encrypted message envelopes; the old PBKDF2 room code is provided only to the client helper and stored locally
- `GET /v1/conversations` — active memberships
- `POST /v1/conversations/dm` — find/create a DM using `peerPublicId`
- `POST /v1/conversations/rooms` — create a private group/channel; returns an invite code once
- `POST /v1/conversations/join` — join with `inviteCode`
- `GET /v1/conversations/{id}/members` — active members (membership required)
- `GET /v1/conversations/{id}/messages?after=0&limit=100` — membership-checked encrypted history
- `POST /v1/conversations/{id}/messages` — append `{ "clientMessageId", "envelope": { "iv", "ct" } }`
- `POST /v1/conversations/{id}/leave` — leave a group/channel (owner transfer/delete is not implemented)

In development, a verification URL is returned only when `DEV_SHOW_VERIFICATION_LINK=true`. Never enable that option in production. Production requires SMTP and HTTPS. If the web app and API are on different sites, set `COOKIE_SAME_SITE=none` together with `COOKIE_SECURE=true`; otherwise keep the safer `strict` default.

## Important migration rules

- Keep the existing GitHub Pages site and Firebase project unchanged.
- Export data only to a private test environment with adult account-owner/guardian assistance where provider terms require it.
- Never put database passwords, SMTP credentials, JWT secrets or service keys in Git.
- Back up and test restore before any data migration.
- Do not switch production traffic until account migration, data parity, access-control tests and rollback are complete.

## Encrypted object storage

Set `S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`, `S3_ACCESS_KEY_ID`, and `S3_SECRET_ACCESS_KEY`. The bucket must remain private and must not allow anonymous reads. Configure bucket CORS to allow the exact web-app origin and browser `PUT` requests with the `Content-Type` header; expose no public object listing. The API issues 10-minute upload URLs and 5-minute download URLs. The browser encrypts attachment bytes with the conversation AES-GCM key before upload; the API verifies object size and metadata and checks active membership for every download. The old ntfy attachment URLs are not automatically copied; a separate opt-in migration must fetch each ciphertext and upload it through this API before changing message references.


## Legacy encrypted attachment helper (staging only)

`client/legacy-file-migration.js` contains an opt-in browser helper for moving an existing encrypted attachment. It accepts inline legacy base64 ciphertext or a direct HTTPS URL on the exact `ntfy.sh` origin; redirects, other hosts, query strings and fragments are rejected. It copies ciphertext byte-for-byte to the authenticated private-storage upload API, enforces the 400 MiB limit, validates the 12-byte AES-GCM IV, and never decrypts file contents.

The helper returns a new S3 file ID and preserves the legacy IV and media metadata. It does **not** rewrite the imported encrypted message envelope or connect the helper to the current UI. That compatibility work is still required before migrated files can appear in the new client. The live Firebase/ntfy flow remains unchanged.


Legacy attachment mappings use `POST /v1/files/{fileId}/legacy-link` after the ciphertext upload. The API accepts only direct `https://ntfy.sh` URLs, stores only their SHA-256 hash, and binds each hash to a ready file in the same conversation. Members can resolve a hash with `GET /v1/files/legacy-resolve?conversationId=...&urlHash=...`; active conversation membership is required. The raw legacy URL is never stored in PostgreSQL.


### Legacy room message preservation

The room importer reads the old topic `t/{legacyRoomId}/p`, accepts only `type: "msg"` packets with a valid AES-GCM envelope, and confirms that the packet Firebase UID matches the linked sender's legacy profile ID and an imported active member. Envelopes are inserted unchanged and idempotently; the API does not decrypt room history.

The original room code is essential because the old client derived its key as PBKDF2-SHA-256(code, salt `nebula-room`, 100,000 iterations) -> AES-GCM-256. `importLegacyOnlineRoom(api, firebaseUser, legacyRoomId, legacyRoomCode)` verifies the old code produces the supplied legacy room ID and stores the normalized code in browser IndexedDB keyed by the new conversation UUID. It is not sent to the API. The new client must load that locally held code and use `deriveLegacyRoomKey` for the imported history; this compatibility helper is not yet wired into the live UI.


### Legacy attachment migration client

`../client/legacy-migration.js` provides a paginated, client-side migration runner for imported message history. It decrypts each envelope only through a caller-supplied local decrypt function, finds legacy file messages, and moves the original ciphertext into private object storage. URL-backed attachments are linked by a SHA-256 URL digest; inline base64 attachments are linked by a SHA-256 ciphertext digest. This preserves the immutable encrypted message envelope while allowing the new client to resolve the old attachment reference. Repeated runs reuse an existing mapping instead of uploading duplicates.

Ephemeral/vanish attachments are skipped by default to avoid silently changing their privacy semantics. The runner is not connected to the production UI. `loadLegacyAttachmentFromStorage` retrieves ciphertext and `decryptLegacyAttachment` decrypts it locally with the existing chat key.


### One-time NOVA migration from the legacy Cloudflare Worker

The branch includes a signed export endpoint in `../cloudflare-worker-nova.js` and an authenticated importer at `POST /v1/migration/import-nova`. The export contains the old Firebase UID, export timestamp, promo/purchased balances, gift inventory, active marketplace listings, and the recent transaction/received-gift archive. The Worker signs the exact JSON payload with HMAC-SHA-256.

Before using it, take a backup of the old Cloudflare D1 database. Set the same random secret (at least 32 bytes) as the Cloudflare Worker secret `NOVA_MIGRATION_SECRET` and the API environment variable `NOVA_MIGRATION_SECRET`. The browser requests a fresh signed export with the user's Firebase ID token, then submits it to the new API. The API verifies the HMAC, freshness, Firebase-to-NEBULA identity link, and that the destination NOVA ledger and inventory are empty. It imports the two balance buckets, gift quantities, and active marketplace listings exactly once; unknown legacy gift IDs are retained as inactive catalogue entries. The original transaction and received-gift lists are archived and available to that user at `GET /v1/migration/legacy-nova`.

A repeated identical export is idempotent. A different second export or an account with existing new-ledger activity is rejected for manual reconciliation; the importer never adds old balances on top of existing new NOVA activity. The worker code and API route are committed only to this development branch. Neither Cloudflare nor the API has been deployed or configured, and no balances have been transferred.


### Direct-call WebRTC signaling

Authenticated one-to-one conversations now have a short-lived signaling queue for `offer`, `answer`, `ice`, and `end` packets. Both sender and recipient must be active members of the same direct conversation; sender identity and timestamps are server-generated. Signals expire after 60 seconds and can be acknowledged by the recipient. The API does not relay audio/video media: peers still connect through WebRTC, and production calls may require a TURN service. The compatibility bridge in `../client/call-signaling-bridge.js` converts the old `type: call` packets to the new API and reconstructs the packet shape expected by the existing WebRTC handler. It is not wired into the production `index.html` yet.
