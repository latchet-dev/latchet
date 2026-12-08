#!/usr/bin/env node
// Quick start probe for a freshly installed latchet package.
//
// It joins the network, prints what the node sees, optionally makes one real
// transfer to another node and then leaves the network. Running it in a clean
// container is the packaging check: the package must install and work without
// the repository around it.
//
//   node quickstart.mjs [--name N] [--join-file F] [--dial TARGET --port P] [--bytes N]

import {
  emit,
  fail,
  loadSdk,
  parseArgs,
  startNode,
  transfer,
  waitForPeer,
} from './harness.mjs'

async function main() {
  const args = parseArgs(process.argv)
  const sdk = await loadSdk()
  const node = await startNode(args, sdk, 'quickstart')
  const status = node.status()
  emit({
    event: 'up',
    sdk_version: sdk.version,
    node_id: node.nodeId,
    name: node.name,
    network: node.network,
    state: status.state,
    peers: status.peers.map((entry) => entry.peer.name),
  })

  let ok = true
  if (args.has('dial')) {
    const target = args.required('target')
    const port = args.number('port')
    const total = args.number('bytes', 1024 * 1024)
    // The map is pushed asynchronously; wait for the target before dialling.
    await waitForPeer(node, target, 30000)
    const stream = await node.dial(target, port)
    const result = await transfer(stream, total)
    const match =
      result.receivedBytes === total && result.sentHash === result.receivedHash
    emit({
      event: 'dial',
      target,
      port,
      sent_bytes: result.sentBytes,
      received_bytes: result.receivedBytes,
      match,
    })
    ok = ok && match
  }

  await node.shutdown()
  emit({ event: 'stopped', exit: ok ? 0 : 1 })
  process.exitCode = ok ? 0 : 1
}

main().then(
  () => {},
  (error) => fail(error),
)
