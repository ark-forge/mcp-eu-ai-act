# Questions

1. Stripe API (not verified, no network in this run): the delivery route relies on `GET /v1/checkout/sessions/{id}` returning `status` ("complete"/"open"/"expired"), `payment_status`, `subscription` and `customer` as string ids (documented at docs.stripe.com/api/checkout/sessions/object). The fake in the tests is built from that documentation, not from an observed response. A real test-mode call before release would confirm it. `subscription` given as an expanded object is also accepted (id read from it).
2. The delivery route is public and keyed only by the session id (unguessable, `cs_` + >= 10 chars). Anyone holding the id gets the key (same as Stripe's fulfilment guide). The `/api/` nginx rate limit is relied on, as stated in the brief.
3. Keys created before this release carry no `stripe_subscription_id`, so cancelling their subscription revokes nothing. A backfill is out of scope here.
4. Other test files may still assert the old `arkforge.tech/en/` links; the full suite was not run (see report).
