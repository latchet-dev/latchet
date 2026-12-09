// Control for the Node.js SDK memory probe: the same steps over plain `net`
// sockets to an external echo server on loopback, with no Latchet. The
// scenario subtracts this process's readings from the SDK's, so memory
// Node.js and its allocator hold after moving data is not charged to the SDK.
//
// Usage: node memory_control.mjs CTL_DIR [CONNECTIONS] [BYTES] [PORT]
// Prints one JSON line per step: joined, connections-open, closed. Each step
// after the first starts when the matching file appears in CTL_DIR.
import { existsSync } from "node:fs";
import net from "node:net";
import { join } from "node:path";

const [ctl, connArg, bytesArg, portArg] = process.argv.slice(2);
const connections = Number(connArg ?? 100);
const total = Number(bytesArg ?? 100 * 1024 * 1024);
const port = Number(portArg ?? 19400);
const CHUNK = 64 * 1024;

const emit = (row) => process.stdout.write(JSON.stringify(row) + "\n");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function waitFor(name) {
  while (!existsSync(join(ctl, name))) await sleep(100);
}

function openEcho() {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1", () => socket.write("x"));
    socket.once("error", reject);
    socket.once("data", (data) => {
      if (data.toString() !== "x") reject(new Error("the echo server did not answer"));
      else resolve(socket);
    });
  });
}

emit({ event: "joined" });

await waitFor("conns");
const held = [];
for (let i = 0; i < connections; i++) held.push(await openEcho());
emit({ event: "connections-open", count: held.length });

await waitFor("transfer");
const socket = await openEcho();
const received = await new Promise((resolve) => {
  let count = 0;
  socket.on("data", (data) => {
    count += data.length;
    if (count >= total) resolve(count);
  });
  socket.on("close", () => resolve(count));
  const chunk = Buffer.alloc(CHUNK);
  let sent = 0;
  const pump = () => {
    while (sent < total) {
      const size = Math.min(CHUNK, total - sent);
      sent += size;
      if (!socket.write(size === CHUNK ? chunk : chunk.subarray(0, size))) {
        socket.once("drain", pump);
        return;
      }
    }
  };
  pump();
});
socket.destroy();
for (const other of held) other.destroy();
emit({ event: "closed", echoed_bytes: received });
await waitFor("quit");
process.exit(received === total ? 0 : 1);
