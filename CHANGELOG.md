# Changelog

All notable changes to this project are documented in this file.

## [1.1.0] - 2026-11-21

### Server (Cloudflare Worker)
- Optional `PAYMENT_LINK_MAX_SEATS` var (`"plink_team10:10,plink_corp25:25"`) gives individual Stripe Payment Links their own seat cap (`1..64`) for selling multi-seat packs alongside personal licenses on one Worker; unlisted links fall back to `MAX_SEATS`.
- Each purchase's resolved `maxSeats` is read from the verified Stripe Checkout Session's `payment_link` and persisted once in `SeatCoordinator` (`meta.max_seats`) on `/thank-you` or first activation. All subsequent activation, checkout-claim, deactivation, idle-seat eviction, `/thank-you`, and key-recovery flows read `meta.max_seats` first (never shrinking if `PAYMENT_LINK_MAX_SEATS` changes later) and fall back to `MAX_SEATS` for legacy `1.0.0` records.
- When `SEAT_RELEASES_PER_YEAR` is unset (now the shipped default in `worker/wrangler.jsonc`), the rolling 365-day release cap defaults to each purchase's resolved `maxSeats`; setting `SEAT_RELEASES_PER_YEAR` explicitly overrides it (`0..64`).
- `/thank-you`, backup emails, and recovery emails display each license's resolved `maxSeats`.
- No wire-format change: tickets, key hashes, Durable Object names, golden vectors, and the Swift package are unchanged.

## [1.0.0] - 2026-11-13

First public release.

### Mac app (Swift package `SeatStamp`)
- Free trial (30 days by default) sealed with HMAC across four local anchors, with a clock that can't be rolled back.
- Activation with a Stripe Checkout Session ID as the license key, returning an Ed25519-signed `LK1-` ticket bound to the Mac.
- Offline verification on every launch with `CryptoKit`; no license checks after unlock.
- Browser checkout handoff: the app opens a Payment Link and activates itself in the background.
- Deactivation that moves a seat to another Mac, queued and retried until the server answers.
- Key recovery by purchase email, and `shareableLicenseKey` for a second Mac.
- Signed `version.json` update notices with pinned download hosts, verified downloads (SHA-256 and size), replay protection (`manifest_seq`), and offline revocation of refunded orders.
- Optional regional pricing with per-country Payment Links.

### Server (Cloudflare Worker)
- One Worker and one SQLite Durable Object (`SeatCoordinator`), on the Cloudflare free plan, with no third-party dependencies.
- Checks payment, refund, and dispute status with Stripe on demand, with no webhooks and no customer database.
- Atomic seat cap, yearly seat-release budget, and optional eviction of an idle seat.
- Thank-you page with copy, `.txt` download, deep link into the app, and an optional one-time backup email.
- Stores no names, email addresses, or IP addresses, and writes no logs by default.

### Tools and docs
- `license-tool`: keypairs, ticket minting, manifest signing, revocation, key rotation, and admin erase.
- Golden test vectors shared by the Swift and JavaScript test suites.
- Interactive walkthrough site, a menu-bar example app, and guides for integration, Stripe setup, privacy, the threat model, and regional pricing.
