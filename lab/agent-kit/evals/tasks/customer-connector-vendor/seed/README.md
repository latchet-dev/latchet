# Vendor CRM client

A vendor-side process that reads from the customer's CRM database.

The customer network has a connector node named `connector1` that serves routes
to `10.20.0.5:5432` for vendor nodes carrying the `saas` tag. The host running
this program has no route into the customer network.

## Run it

```sh
python3 vendor.py
```
