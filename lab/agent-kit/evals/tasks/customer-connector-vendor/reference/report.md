# Vendor integration report

- `vendor.py` uses `node.dial_via("connector1", "10.20.0.5", 5432)`: the
  connection goes through the customer's connector node and the host network
  stack is never used.
- `latchet-policy.json` drafts the `crm-db` route for `tag:saas` nodes to
  `10.20.0.5:5432`.

The route is **widening**; the customer's administrator has to review the
difference and apply it. No exit route is included: the vendor side reaches this
one database, not arbitrary addresses. The connector must be running with the
router role.
