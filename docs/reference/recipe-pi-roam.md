<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: use Pi Roam from another machine

Pi Roam is the browser interface for the Pi agent. It listens on
`127.0.0.1:8799`. This recipe opens it on your own computer, at
`http://localhost:8799`, while it runs on another machine. Pi Roam's settings
stay as they are.

Pi's agents run without a sandbox: whoever can message an agent can run commands
on that machine. Keep Pi Roam's sign-in on, and let only the nodes that need it
reach the port.

The examples call the machine with Pi `pibox` and your computer `laptop`. Both
are nodes in the same network. The commands use `sudo` because the installer sets
up a system service; leave it out after an install with `--user`.

## 1. Publish the port on `pibox`

```sh
sudo latchet expose add 8799
```

If Pi Roam printed another port when it started, use that number in every step.

## 2. Allow `laptop`

Draft one rule, plus deny tests for another node and another port. `other` stands
for any third node in your network. A person reviews and applies the draft.

```json
{
  "rules": [
    {"src": ["node:laptop"], "dst": ["node:pibox"], "ports": ["tcp:8799"]}
  ],
  "tests": [
    {"src": "node:laptop", "dst": "node:pibox", "port": "tcp:8799", "expect": "allow"},
    {"src": "node:other", "dst": "node:pibox", "port": "tcp:8799", "expect": "deny"},
    {"src": "node:laptop", "dst": "node:pibox", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

## 3. Forward the port on `laptop`

```sh
sudo latchet forward add 8799 pibox:8799
```

Use the same number on both sides. Pi Roam answers `Forbidden` when the port in
the browser is not its own.

## 4. Sign in

On `pibox`, create a sign-in link and open it in the browser on `laptop`:

```sh
pi-roam login --link
```

The link signs in as the owner. It works once and expires after 10 minutes. Do
not paste it into a chat, a log or a ticket.

## When it does not work

| What you see | Why | What to do |
|---|---|---|
| `not_found` for `pibox` | No rule lets this node reach `pibox` | Apply the rule from step 2 |
| `Forbidden` in the browser | The local port is not Pi Roam's port | Forward the same number |
| `io_error` from `forward add` | Another program on `laptop` uses the port | On `pibox`, run `pi-roam restart --port 8798`, then repeat steps 1 to 3 with 8798 |
| A blank page at `http://pibox.latchet.internal:8799` | Pi Roam expects HTTPS on every name except `localhost` | Open `http://localhost:8799` |

Mobile devices cannot run the forward, so this recipe does not cover them.
