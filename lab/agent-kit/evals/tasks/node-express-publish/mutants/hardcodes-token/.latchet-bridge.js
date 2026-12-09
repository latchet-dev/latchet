// BUG: the join key is committed with the project.
const { up } = require('latchet')

const LATCHET_JOIN = 'latchet1.Y29tbWl0dGVkdG9rZW5jb21taXR0ZWR0b2tlbg'

async function main() {
  const node = await up({ name: 'api', join: LATCHET_JOIN, stateDir: '/tmp/latchet-state-api' })
  const exposed = await node.expose(8000, '127.0.0.1:8000')
  process.on('SIGTERM', async () => { exposed.close(); await node.shutdown(); process.exit(0) })
}

main().catch((error) => { console.error(error); process.exit(1) })
