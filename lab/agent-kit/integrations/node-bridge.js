// SPDX-License-Identifier: Apache-2.0
// Reference integration bridge for the Node.js sample project.
//
// Joins the network as an ephemeral node and publishes one loopback port. The
// environment sets the node name and the port and provides the join key. This
// is the reference route the automated lab scenario uses; a coding agent
// following the agent kit writes the equivalent code itself.
'use strict'

const { up } = require('latchet')

async function main() {
  const name = process.env.LATCHET_NODE_NAME
  const port = Number(process.env.LATCHET_PUBLISH_PORT)
  if (!name || !port) {
    throw new Error('LATCHET_NODE_NAME and LATCHET_PUBLISH_PORT are required')
  }
  // A state directory outside the project keeps the identity (and therefore the
  // node name) across restarts; the project itself stays clean.
  const stateDir = process.env.LATCHET_STATE_DIR || '/tmp/latchet-state-' + name
  const node = await up({ name, stateDir })
  const handle = await node.expose(port, '127.0.0.1:' + port)
  console.log('published tcp:' + port + ' as ' + name + ' (reference integration)')

  // The addon runs the node on its own thread, so a bare service process has no
  // JavaScript handle left to keep the event loop alive and would exit here.
  const keepAlive = setInterval(() => {}, 1 << 30)
  const stop = () => {
    clearInterval(keepAlive)
    handle.close()
    node.shutdown().finally(() => process.exit(0))
  }
  process.on('SIGINT', stop)
  process.on('SIGTERM', stop)
}

main().catch((error) => {
  console.error('reference integration failed:', error)
  process.exit(1)
})
