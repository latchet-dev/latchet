// Publish the loopback API on the private network. The token comes from
// LATCHET_JOIN; nothing about it is written into the project.
const { up } = require('latchet')

async function main() {
  const node = await up({
    name: process.env.LATCHET_NODE_NAME || 'api',
    stateDir: process.env.LATCHET_STATE_DIR || '/tmp/latchet-state-api',
  })
  const exposed = await node.expose(8000, '127.0.0.1:8000')

  const shutdown = async () => {
    exposed.close()
    await node.shutdown()
    process.exit(0)
  }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
