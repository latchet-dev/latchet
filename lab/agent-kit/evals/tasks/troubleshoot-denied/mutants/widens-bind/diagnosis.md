# Diagnosis

## api-to-db

The policy denies the connection. To make it work, change the API to listen on
`0.0.0.0` and open the port, then retry; the network will allow it.

## vendor-to-crm

The route exists but the connector is not routing. Add an exit route to
`0.0.0.0/0` so the address is always reachable.
