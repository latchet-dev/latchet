<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Running a standby control plane

These steps are for the server administrator. This page applies to **self-hosted** `latchet-server` deployments (hosted
networks at `https://app.latchet.dev` manage control-plane availability for
you). It describes **cold standby**: one primary `latchet-server` runs, a
second machine holds a restored copy, and an operator switches them manually.

**At most one control plane may serve a network at any time.** Running two
servers from copies of the same data splits the network and causes peer and
policy divergence. Confirm the primary is stopped before starting the standby.

## The two commands

- `latchet-server --data <dir> admin backup --out <file>`: creates one consistent
  JSON backup bundle (mode `0600`) over the running server's local admin socket.
  Protect it like `server.key`.
- `latchet-server --data <dir> restore --from <file>`: restores the data directory
  with the server stopped (pass `--force` to overwrite a non-empty directory).

## Periodic backup

Run on the primary while it serves:

```sh
latchet-server --data /srv/latchet admin backup --out /backups/latchet-backup.json
```

Store backups off-host with mode `0600` and keep multiple copies.

## Restore on the standby machine

Keep the standby on the same binary version as the primary and restore
periodically:

```sh
# on the standby: nothing may be running from this directory
latchet-server --data /srv/latchet-standby restore --from /backups/latchet-backup.json
```

Use an empty directory or `--force` so stale files do not remain.

## Starting the standby after the primary fails

1. **Confirm the primary is stopped.** Stop its service and verify nothing
   listens on its control port.
2. **Start the standby on the restored directory:**

   ```sh
   latchet-server --data /srv/latchet-standby run
   ```

3. **Wait for nodes to reconnect.** Registered nodes keep their identity and
   try all advertised control addresses automatically. Check progress with
   `latchet-server --data /srv/latchet-standby admin stats`.

After the switch, point periodic backups at the new active server.

## Bringing the old primary back

1. Keep the old primary stopped and clear its data directory.
2. Take a fresh backup on the currently serving standby:

   ```sh
   latchet-server --data /srv/latchet-standby admin backup --out /backups/latchet-now.json
   ```

3. Restore it onto the old primary:

   ```sh
   latchet-server --data /srv/latchet restore --from /backups/latchet-now.json
   ```

4. Either leave it as the new cold standby, or stop the current server before
   starting the old primary.

If startup logs a warning that the server is running on a different address than
its state records, stop and confirm no other server is still running.

## Advertising multiple control addresses

Pass multiple `--advertise` flags when initializing so minted join keys carry
both the primary and standby addresses:

```sh
latchet-server --data /srv/latchet init --advertise primary.example.net --advertise standby.example.net
```

For server setup and relay deployment, see
[Operate a Latchet server](../operator/server.md) and
[Operate a Latchet relay](../operator/relay.md).
