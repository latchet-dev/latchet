<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Use private DNS in the user's browser, command line tools or proxy app

The user wants a browser, `curl` or `git`, or the proxy app they already run, to
open private services by their own names (for example
`https://wiki.example.com`), without a virtual network card and without changing
the system's DNS. The node serves a local proxy for that. It sends private DNS
names through Latchet and connects every other destination directly, so the
proxy setting can stay on for all traffic. Follow the order below and stop where it says to ask: this changes settings on
the user's machine.

The commands and the copy-paste snippets for each app are on one page:
[Use private DNS in a browser or a proxy app](../operator/local-proxy.md).
Use its snippets as they are; do not retype them.

## 1. Read the situation

```sh
latchet local-proxy --json
```

- `enabled: false`: the proxy is off. Run `latchet set local-proxy on`; it restarts
  the node inside the daemon, keeps the setting, and in user mode (non-root,
  non-ephemeral) sets the automatic proxy URL (PAC) when no other proxy is in
  use (per-user on Windows and Linux GNOME/KDE; machine-wide on macOS). System
  services, root runs, and `--ephemeral` nodes do not change system proxy
  settings. If `latchet set` says
  the start command declares it, tell the user to add `--local-proxy` (or
  `LATCHET_LOCAL_PROXY=on`) there and restart the service.
  Do not go on until `enabled` is `true`.
- `address`, `http_url`, `endpoints`: where the proxy, the script and the name
  lists are. Use these URLs, not the defaults, in everything you write.
- `detected.system_proxy`: whether the operating system's proxy setting is on and
  what it holds. `system_proxy_is_latchet: true` means it already points at
  Latchet and you are done after step 4.
- `detected.default_route.other_tun: true`: another program's tunnel carries the
  way out. Read step 3.
- `detected.proxy_apps`: proxy apps with a configuration on this machine, and
  where it is.

Never write credentials, join keys or tokens into a config you edit. The lists
the proxy serves contain only names and networks.

## 2. Pick the branch

1. **A proxy app is listed in `detected.proxy_apps`, or the system proxy is set to
   something else.** The app owns the proxy setting. Do not touch the system
   setting. Add Latchet to the app's config (step 3).
2. **Nothing of the sort, and the user wants command line tools to use it.** Run
   `latchet local-proxy --env` and use its output as it is: in the current shell
   with `eval "$(latchet local-proxy --env)"`, or as a line in the shell's startup
   file once the user says yes. Do not retype the variables.
3. **Nothing of the sort, and the user wants the browser to use it.** In user
   mode (non-root, non-ephemeral) on macOS, Windows, GNOME and KDE, turning
   `local-proxy` on already sets the system automatic proxy URL to
   `endpoints.pac` (`system_proxy_is_latchet: true`; per-user on Windows and
   Linux GNOME/KDE, machine-wide on macOS). For system services, root runs,
   `--ephemeral` nodes, another desktop, or a browser with its own setting
   (such as Firefox), set either a manual HTTP proxy at `address` or the
   automatic proxy URL to `endpoints.pac`, using the command on the docs page.
   Say first which command you will run and wait for the user's yes.
4. **A browser extension is in use** (SwitchyOmega or similar): tell the user to add
   a PAC profile with the `endpoints.pac` address. You cannot do this for them.
5. **The machine must send public traffic through a company proxy.** Send only the
   private DNS names to Latchet (the script, or the proxy app's rules): the Latchet
   proxy connects public destinations directly, around the company proxy.

## 3. Edit the proxy app's config

Do these in order, and ask the user before the first write:

1. Tell the user which file you will change and that you will add Latchet's
   provider, rule and DNS snippet. Wait for the yes.
2. Back the file up next to the original, for example
   `config.yaml.latchet-backup`. Do not overwrite an existing backup.
3. Add only the Latchet snippet for that app from the docs page: the proxy
   provider, the rule provider, the rule and the DNS rule. Do not remove or
   reorder anything else. The Latchet rules must come before any rule that catches
   everything, and the `latchet` process must be sent direct (the
   `PROCESS-NAME,latchet,DIRECT` rule, or `process_name` in sing-box) when the app
   runs its own tunnel mode or `default_route.other_tun` is true.
4. Reload the app so it reads the change: Clash Verge and Mihomo have a reload or
   "update profile" action, `mihomo` and `sing-box` take a reload signal or a
   restart, Surge reloads from its menu. If you cannot reload it, tell the user to.
   For Clash Verge, change the profile's Merge file instead of the generated
   runtime file, or the next refresh removes your change.
5. If the app rejects the file, restore the backup at once and report the error.

App files: Clash and Mihomo use `config.yaml`; sing-box uses `config.json`; Surge
uses the profile `.conf`. `detected.proxy_apps[].config` gives the place.

## 4. Check it

Use the user's own proxy path, not the Latchet one, so the result proves the
whole chain. Replace the name with one of theirs:

```sh
latchet peers --json                                  # names the node can see
curl -sS -o /dev/null -w '%{http_code}\n' --proxy http://127.0.0.1:7890 https://wiki.example.com/
```

`7890` is the app's own listening port (a Clash or Mihomo default; read it from the
app's config). With no proxy app, check the Latchet proxy directly:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' --proxy http://127.0.0.1:7378 https://wiki.example.com/
```

A `403` from the Latchet proxy for a private DNS name means the network refused it:
no such node, custom name or route, or the policy does not allow it (check
`latchet peers --json` and `latchet routes --json`). A `502` for a public address
means this machine cannot reach it, with or without the proxy. Run `latchet doctor --json` last: the
`local-proxy` and `proxy-app` checks say what is still in the way.

## Rules

- Ask before changing any file or setting outside the project (in user mode,
  Latchet itself sets the system automatic proxy URL when no other proxy is
  active — per-user on Windows and Linux GNOME/KDE, machine-wide on macOS — and
  restores it on shutdown; system services, root runs, and `--ephemeral` nodes
  do not change system proxy settings). Say what you will change first.
- Do not make the local proxy listen on anything but a loopback address, and do
  not publish its port: it asks for no password.
- Leave everything you did not add exactly as it was, and tell the user how to
  undo what you did (restore the backup, or the one command that turns the system
  setting off, on the docs page).
