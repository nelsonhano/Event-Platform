# Event Platform — Technical Audit & Blueprint

**Repo:** `event_platform` (branch `feat/funnel`)
**Stack:** Next.js 14 · Clerk · MongoDB/Mongoose · Stripe
**Findings:** 11 confirmed
**Prepared:** 2026-07-06

---

## 0 · Reality check

The originating brief described a high-throughput ticketing platform: inventory locking, seat maps, real-time sold counts, QR check-in, coupons, multi-role RBAC. Reading the actual repository first matters more than auditing an imagined system.

**What this codebase actually is:** a Next.js 14 App Router app ("evently") with Clerk auth, MongoDB/Mongoose, and Stripe Checkout. One order = one ticket, one line item, quantity fixed at 1. No separate backend service.

**Confirmed absent from the codebase** — not audited because there's nothing to audit yet:

- Ticket/TicketType or inventory-count model (Event has no capacity field at all)
- Seat maps or seat-level locking
- Redis, any cache layer, any queue (BullMQ/SQS/RabbitMQ)
- Real-time layer — no Socket.IO/ws/SSE/Pusher/Ably anywhere
- Coupons / promo codes
- QR check-in, scanning, or offline sync
- A `role` field on `User`, or any RBAC beyond ad hoc ownership checks
- Rate limiting of any kind
- Dockerfile, `vercel.json`, or CI/CD pipeline

Section 1 is a real audit of the code that exists today. Section 3 is a build blueprint for the capabilities the original brief assumed, since none of it exists yet.

---

## 1 · Confirmed findings

**Summary:** 2 Critical · 3 High · 4 Medium · 2 Low/Info

### F-01 — Any authenticated user can delete any organizer's event — `Critical`

**Files:** `lib/actions/event.actions.ts:86-95`, `components/shared/DeleteConfirmation.tsx:44-46`

**Issue:** `deleteEvent` runs `Event.findByIdAndDelete(eventId)` with zero ownership or auth check. The delete button is only hidden client-side when `isEventCreator` is false — but the server action itself has no gate, so it's reachable directly with any other event's ID.

**Impact:** Destructive, unrecoverable (no soft-delete), and it leaves orphaned `Order` documents pointing at a deleted event — buyers keep a "ticket" to nothing.

**Fix:** Mirror the check already used in `updateEvent` (`event.actions.ts:68-70`): load the event, compare `organizer` against the caller's `userId`, throw before deleting. Centralize this as a shared guard (see F-03, same bug pattern).

### F-02 — File upload endpoint has no real authentication — `Critical`

**Files:** `app/api/uploadthing/core.ts:5`, `middleware.ts:11-15`

**Issue:** UploadThing's scaffold placeholder — `const auth = (req) => ({ id: "fakeId" })` — was never replaced with real Clerk auth, and the route is also listed in Clerk's `ignoredRoutes`, so no middleware check runs either.

**Impact:** Any anonymous request can upload files and get back a hosted URL — storage-cost abuse, and a foothold for hosting unrelated/abusive content on your UploadThing account.

**Fix:** Replace the fake `auth` function with a real Clerk session check (`auth()` from `@clerk/nextjs`), reject when no session, and remove the route from `ignoredRoutes` so middleware also covers it.

### F-03 — Orders page leaks any organizer's buyer list (IDOR) — `High`

**Files:** `app/(root)/orders/page.tsx:8-11`, `lib/actions/order.actions.ts:108`

**Issue:** `getOrdersByEvent({ eventId })` is called with an `eventId` taken straight from the URL query string, with no check that the caller organizes that event.

**Impact:** Any logged-in user who knows or guesses another organizer's `eventId` can view that event's full buyer list — names, order IDs, amounts — at `/orders?eventId=<id>`. That's PII exposure across tenants.

**Fix:** Same ownership check as F-01/`updateEvent`, applied before the query runs. Consider a single `assertOrganizerOf(eventId, userId)` helper reused by update, delete, and the orders view so this class of bug can't recur per-callsite.

### F-04 — Checkout price is trusted from the client, not re-validated server-side — `High`

**Files:** `lib/actions/order.actions.ts:13-31`, `components/shared/Checkout.tsx:23-33`

**Issue:** `checkoutOrder` builds the Stripe `unit_amount` straight from a client-supplied `order.price`/`order.isFree`, instead of re-fetching the authoritative price from `Event.findById(order.eventId)` on the server.

**Impact:** A tampered call to this server action can create a valid Stripe Checkout Session at an arbitrary price — classic price-manipulation / business-logic bypass. This is the single highest-value fix before this app touches real money at scale.

**Fix:** Inside `checkoutOrder`, look up the `Event` by ID and derive `price`/`isFree` from that document only. Never trust pricing fields that round-tripped through the client.

### F-05 — Unescaped user input into a live MongoDB regex (ReDoS), reachable via F-03 — `High`

**Files:** `lib/actions/order.actions.ts:108`, `app/(root)/orders/page.tsx:9`

**Issue:** `{ buyer: { $regex: RegExp(searchString, 'i') } }` — `searchString` comes directly from the page's `query` param, unescaped, straight into `RegExp(...)`.

**Impact:** A crafted pattern can trigger catastrophic backtracking (ReDoS) on the query. Because F-03 means this endpoint isn't even gated to the event's real organizer, any authenticated user can hit it against any event.

**Fix:** Escape regex metacharacters in `searchString` before building the pattern (or use a text index / literal substring match instead of a live regex). Fixing F-03 narrows exposure but doesn't remove the ReDoS itself.

### F-06 — Stripe webhook returns 200 on signature failure, and leaks the raw error — `Medium`

**Files:** `app/api/webhook/stripe/route.ts:14-17`

**Issue:** When `constructEvent` throws, the handler responds with `NextResponse.json({ message, error: err })` using the default 200 status.

**Impact:** Stripe treats 2xx as "delivered successfully" and won't retry — so a forged or malformed signature attempt is silently swallowed instead of surfaced, making tampering attempts and misconfigured secrets harder to notice operationally. The raw `err` object in the body is also minor internal-detail leakage.

**Fix:** Return status 400 on verification failure, and log/alert rather than echoing `err` back in the response body.

### F-07 — Clerk webhook verifies a re-serialized body, not the raw request bytes — `Medium`

**Files:** `app/api/webhook/clerk/route.ts:31-32`

**Issue:** `const payload = await req.json(); const body = JSON.stringify(payload);` — Svix signatures are computed over exact raw bytes; parsing then re-stringifying is a documented anti-pattern even though it happens to round-trip for typical compact JSON.

**Impact:** Fragile verification — a future proxy, formatting change, or edge case could silently break or weaken signature checking. Contrast with the Stripe handler, which correctly reads `request.text()` (`route.ts:6`).

**Fix:** Read the raw request body as text and verify against that directly, matching the Stripe handler's pattern.

### F-08 — No idempotent handling of duplicate Stripe events — `Medium`

**Files:** `lib/database/models/order.model.ts:32-36`, `lib/actions/order.actions.ts:51-55`

**Issue:** The only replay/duplicate defense is the `unique: true` constraint on `Order.stripeId`. On a legitimate webhook redelivery, `Order.create()` throws a duplicate-key error that's just logged and re-thrown — not treated as "already processed, return 200."

**Impact:** Stripe redelivers webhooks on any non-2xx or timeout; without a clean idempotent no-op, redeliveries surface as errors and Stripe keeps retrying a call that will never succeed.

**Fix:** Catch the duplicate-key case explicitly and return 200 with a no-op — don't rely on an uncaught exception to enforce idempotency.

### F-09 — No rate limiting anywhere in the app — `Medium`

**Files:** `lib/actions/order.actions.ts` (`checkoutOrder`)

**Issue:** Nothing throttles repeated calls to `checkoutOrder`, the orders search (F-05), or any other server action. Login/OTP is fully delegated to Clerk's hosted UI with no app-level layer on top.

**Impact:** Low today only because there's no scarce inventory to scalp — but this is the gap that turns into real scalping-bot and DoS exposure the moment ticket capacity (Section 3) ships. Fix the habit now, not after the feature.

**Fix:** Add an edge/middleware rate limiter (e.g. Upstash Redis + `@upstash/ratelimit`) in front of checkout and search actions before capacity-limited tickets exist.

### F-10 — Price fields stored as String, not fixed-point numbers — `Low`

**Files:** `lib/database/models/event.model.ts:27`, `lib/database/models/order.model.ts:37-39`

**Issue:** `price` and `totalAmount` are `String`, converted via `Number(order.price) * 100` at checkout time.

**Impact:** Not an active exploit today, but fragile for a payment system's source of truth — locale formatting and floating-point rounding risk creeping in.

**Fix:** Store money as integer minor units (cents) from the start; format for display only.

### F-11 — No refund handling — canceled orders stay valid forever — `Low`

**Files:** `app/api/webhook/stripe/route.ts:23`

**Issue:** Only `checkout.session.completed` is handled; no `charge.refunded` or `payment_intent.payment_failed` handler exists, and `Order` has no `status` field.

**Impact:** Limited today since there's no check-in flow to abuse a stale "valid" order against — but it's latent, and becomes a real double-use risk the moment Section 3's check-in flow ships.

**Fix:** Add a `status` field to `Order` and handle refund/failure webhook events to keep it in sync.

---

## 2 · STRIDE threat model

| Category | Scenario | Status |
|---|---|---|
| Tampering | Client sends a manipulated price to `checkoutOrder`, buys a ticket below face value | **Live today** — F-04 |
| Elevation of privilege | Regular attendee deletes or reads order data for an event they don't organize | **Live today** — F-01, F-03 |
| Information disclosure | Buyer PII (names, amounts) exposed cross-tenant via unguarded `eventId` query param | **Live today** — F-03 |
| Denial of service | Crafted search string triggers regex backtracking on the orders query | **Live today** — F-05 |
| Repudiation / spoofing | Forged webhook payload accepted due to fragile signature verification | Latent — F-07 |
| Elevation of privilege | Scalping bots exhaust ticket inventory for a capped event faster than real buyers, no CAPTCHA/rate-limit/queue in the way | Not yet possible — no inventory model exists (Section 3) |
| Tampering | Concurrent buyers both "win" the last ticket for a capacity-limited event (overselling) | Not yet possible — nothing to oversell (Section 3) |
| Spoofing | Forged or replayed QR ticket used for duplicate entry | Not yet possible — no check-in flow exists (Section 3) |

---

## 3 · Feature blueprint

None of the following exist in the repo yet. This is design guidance for building each one so the hard problems — overselling, replay, price integrity — are solved architecturally rather than patched in after a launch-day incident.

### 🎟️ Ticket inventory & checkout — doesn't exist, highest leverage to build right

- Add a `TicketType` model with `capacity` and `sold` counters, referencing `Event`.
- Decrement atomically with a conditional update — `findOneAndUpdate({ _id, $expr: { $lt: ["$sold", "$capacity"] } }, { $inc: { sold: 1 } })` — Mongo's equivalent of an optimistic lock, no SELECT-then-write gap.
- For genuine high-concurrency "drops," a DB counter alone will queue on the same document under extreme write contention. Layer a Redis `INCR`-with-cap or a short-TTL hold key in front, released on checkout abandonment or expiry.
- Always derive price server-side from the `TicketType`/`Event` record (this also closes F-04).
- For "thousands competing for 100 tickets," consider a virtual waiting room (queue token issued on arrival, admitted in order) rather than letting every client race the same write.

### 📡 Real-time sold/seat state — doesn't exist

- Current app re-renders via `revalidatePath` on next navigation — fine for low contention, invisible for live "3 left" counters.
- If you add live counts, push via Pusher/Ably (managed) or Socket.IO (self-hosted) — don't hold authoritative inventory state in the socket layer itself, only broadcast after the DB write commits.
- On disconnect/reconnect, always re-fetch current state from the DB rather than trusting the last message the client held — sockets should mirror state, never own it.

### 💳 Payments & webhooks — partially exists, hardening needed

- Store processed Stripe `event.id`s (not just `Order.stripeId`) so any event type can be deduped, not just checkout completion.
- Handle `charge.refunded` and `payment_intent.payment_failed`; add `Order.status` (`paid`/`refunded`/`failed`) and check it anywhere a ticket's validity matters.
- If coupons are added later: validate server-side against the event/ticket type, cap total redemptions with an atomic counter (same pattern as inventory), and decide explicitly whether stacking is allowed rather than leaving it to accidental cart logic.

### 🔳 QR check-in & access control — doesn't exist

- Ticket token = signed JWT/HMAC over `{ orderId, eventId, exp }` — never a raw database ID, which is trivially guessable/shareable.
- Check-in is an atomic conditional update: `findOneAndUpdate({ _id: orderId, checkedInAt: null }, { $set: { checkedInAt: now } })` — a second scan of the same QR fails the match, preventing replay/duplicate entry inherently, no separate "is it used" read-then-write race.
- For offline scanners: sync a signed allow-list to the device ahead of time, queue check-in events locally, and resolve conflicts server-side on reconnect using the same conditional-update rule (first write wins, everything after is a duplicate rejection, not an error).
- Rate-limit the check-in endpoint per scanner-device credential, not just per IP, since legitimate door traffic is bursty by nature.

---

## 4 · Infrastructure & RBAC checklist

Cross-cutting items — apply these once, reuse everywhere, rather than re-deriving auth logic per route.

- [ ] Add a `role` field to `User` (`admin` / `organizer` / `staff` / `attendee`) — today there is none, and "organizer" is only inferred by object-ownership comparison, inconsistently applied (present on update, absent on delete — F-01).
- [ ] Centralize ownership + role checks into one guard helper, called from every mutating action — the F-01/F-03 bugs are the same root cause (a check that exists in one action and was forgotten in a sibling one) appearing twice.
- [ ] Put a rate limiter in front of checkout, search, and (once it exists) check-in — Upstash Redis or equivalent, keyed by user + IP.
- [ ] Move money fields to integer minor units now, before more code depends on the current string representation (F-10).
- [ ] Decide on an explicit CI pipeline (currently none exists) — at minimum, typecheck + lint on PR, since there's no automated gate today.
- [ ] Confirm the Clerk JWT template that populates `sessionClaims.userId` is actually configured in the live Clerk project — every ownership check in the app (`event.actions.ts`, `Card.tsx`, `profile/page.tsx`) silently degrades to `undefined === undefined` comparisons if that template is ever missing, which is not verifiable from the repo alone.

---

## 5 · Code review checkpoints

Patterns to watch for as this codebase grows — generalized from the findings above.

- [ ] Any server action that mutates or reads by ID from a client-supplied param — does it check the caller owns/administers that resource, or only that they're *logged in*? (F-01, F-03)
- [ ] Any price, quantity, or discount value used in a payment call — is it re-derived server-side, or trusted from whatever the client sent? (F-04)
- [ ] Any user-supplied string passed into `RegExp(...)`, a shell command, or a template — is it escaped? (F-05)
- [ ] Any webhook handler — does it verify against raw request bytes (not re-parsed/re-serialized JSON), return non-2xx on verification failure, and handle redelivery as an idempotent no-op rather than an uncaught exception? (F-06, F-07, F-08)
- [ ] Any "available quantity" concept — is the decrement one atomic conditional write, or a separate read-then-write that a concurrent request can interleave with?
- [ ] Any "has this token/code been used" check — is the check-and-mark a single atomic operation, or two steps that a replay can race between?

---

## 6 · Suggested priority order

| Order | Item | Why first |
|---|---|---|
| 1 | F-02 — fix UploadThing fake auth | Unauthenticated, actively abusable, one-line fix |
| 2 | F-01 — add ownership check to `deleteEvent` | Destructive and currently open to any user |
| 3 | F-04 — server-side price derivation | Direct revenue exposure once real traffic hits checkout |
| 4 | F-03 / F-05 — orders IDOR + ReDoS | Same fix (organizer check) closes both at once |
| 5 | F-06 / F-07 / F-08 — webhook hardening | Correctness/observability, not urgent but cheap to batch together |
| 6 | Section 3 — ticket inventory model | Do this before advertising a "limited capacity" event; retrofitting atomic locking after launch is much harder than designing it in |
| 7 | Section 4 — RBAC role field + centralized guard | Pays down F-01/F-03's root cause so the next feature can't reintroduce it |

---

*Prepared from a direct read of the repository at `event_platform`, branch `feat/funnel`. File:line references reflect that snapshot — re-verify against HEAD before treating them as current.*
