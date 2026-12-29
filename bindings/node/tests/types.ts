// Compile-time checks for the declarations. Run with `npm run check:types`;
// a missing field, a wrong argument type or a widened union fails tsc.

import type { Agent as HttpAgent } from 'node:http'
import type { Agent as HttpsAgent } from 'node:https'
import { maxUdpPayload, up, version } from '../index.js'
import type {
  FallbackReason,
  HttpAgentOptions,
  Node,
  NodeEvent,
  NodeStatus,
  PeerInfo,
  PeerStream,
  PeerStatus,
  RouteInfo,
  Server,
  ServiceHandle,
  LatchetError,
  UdpDatagram,
  UdpListener,
  UdpSocket,
  UpOptions,
} from '../index.js'

async function useApi(): Promise<void> {
  const options: UpOptions = { join: 'token', name: 'api', ephemeral: true, router: true }
  const node: Node = await up(options)
  const nodeId: string = node.nodeId
  const name: string | null = node.name
  const networkSuffix: string | null = node.network?.suffix ?? null
  void nodeId
  void name
  void networkSuffix

  const server: Server = await node.listen(8000)
  const port: number = server.port
  void port
  server.on('connection', (stream: PeerStream, peer: PeerInfo | null) => {
    const peerName: string = peer?.name ?? 'unknown'
    void peerName
    stream.on('data', (chunk: Buffer) => {
      void chunk
    })
    stream.end()
  })
  server.on('close', () => {})
  server.on('error', (error: LatchetError) => {
    const code: string = error.code
    void code
  })

  const stream: PeerStream = await node.dial('db', 5432)
  const dialledPeer: PeerInfo | null = stream.peer
  void dialledPeer
  stream.write(Buffer.from('ping'))
  stream.end()

  const exposed: ServiceHandle = await node.expose(80, '127.0.0.1:8000')
  const exposedPort: number = exposed.port
  void exposedPort
  exposed.close()
  const forwarded: ServiceHandle = await node.forward(15432, 'db', 5432)
  forwarded.close()

  const proxyUrl: string = await node.proxy()
  const socks5Url: string = await node.socks5Proxy()
  const defaultAgent: HttpAgent = await node.httpAgent()
  const httpOnlyOptions: HttpAgentOptions = { protocol: 'http:', keepAlive: true }
  const httpOnlyAgent: HttpAgent = await node.httpAgent(httpOnlyOptions)
  const httpsAgent: HttpsAgent = await node.httpAgent({
    protocol: 'https:',
    rejectUnauthorized: true,
  })
  const fetchedFromString: Response = await node.fetch(
    'http://llm.latchet.internal:8080/v1/models',
    { method: 'GET', redirect: 'follow' },
  )
  const fetchedFromUrl: Response = await node.fetch(
    new URL('http://llm.latchet.internal:8080/v1/models'),
  )
  const fetchedFromRequest: Response = await node.fetch(
    new Request('http://llm.latchet.internal:8080/v1/models'),
  )
  const boundFetch: typeof globalThis.fetch = node.fetch.bind(node)
  // @ts-expect-error unsupported protocol literal
  await node.httpAgent({ protocol: 'ftp:' })
  void proxyUrl
  void socks5Url
  void defaultAgent
  void httpOnlyAgent
  void httpsAgent
  void fetchedFromString
  void fetchedFromUrl
  void fetchedFromRequest
  void boundFetch

  const udpListener: UdpListener = await node.bindUdp(5353)
  const udpPort: number = udpListener.port
  void udpPort
  const datagram: UdpDatagram | null = await udpListener.recvFrom()
  if (datagram !== null) {
    const payload: Buffer = datagram.data
    const from: PeerInfo = datagram.peer
    udpListener.sendTo(datagram.peer, payload)
    udpListener.sendTo(datagram.peer.key, new Uint8Array([1]))
    // @ts-expect-error a datagram payload is bytes, not a string
    udpListener.sendTo(datagram.peer, 'ping')
    void from
  }
  const udpSocket: UdpSocket = await node.dialUdp('db', 5353)
  const udpPeer: string = udpSocket.peer
  const flowId: number = udpSocket.flowId
  void udpPeer
  void flowId
  udpSocket.send(Buffer.from('ping'))
  // @ts-expect-error a datagram payload is bytes, not a string
  udpSocket.send('ping')
  const reply: Buffer | null = await udpSocket.recv()
  void reply
  const limit: number = maxUdpPayload
  void limit
  const routedStream: PeerStream = await node.dialVia(
    'connector1',
    '10.20.0.5',
    5432,
  )
  routedStream.end()
  const routedSocket: UdpSocket = await node.dialUdpVia(
    'connector1',
    '10.20.0.7',
    9300,
  )
  routedSocket.send(Buffer.from('ping'))
  await routedSocket.close()
  const routes: RouteInfo[] = node.routes()
  const routerActive: boolean = node.isRouter()
  void routerActive
  node.setRouter(true)
  node.setRouter(false)
  // @ts-expect-error setRouter expects a boolean
  node.setRouter('true')
  for (const route of routes) {
    const routeName: string = route.name
    const router: string = route.via
    const targets: readonly string[] = route.targets
    const routePorts: readonly string[] = route.ports
    void routeName
    void router
    void targets
    void routePorts
  }
  // @ts-expect-error the router comes first and is a string
  await node.dialVia(42, '10.20.0.5', 5432)
  // @ts-expect-error a routed port is a number
  await node.dialUdpVia('connector1', '10.20.0.7', '9300')
  const minted: string = await node.mintJoinToken(['db'], 60)
  void minted
  const childKey = await node.mintChildKey(['db'], 60)
  const childToken: string = childKey.token
  const childKeyId: string | null = childKey.keyId
  const childExpiresAt: number | null = childKey.expiresAt
  void childToken
  void childKeyId
  void childExpiresAt
  if (childKey.keyId !== null) {
    await node.revokeChildKey(childKey.keyId)
  }
  const udpSocket2: UdpSocket = udpSocket
  void udpSocket2
  await udpListener.close()
  await udpSocket.close()

  const peer: PeerInfo = node.whois('127.0.0.1', 53122)
  const peers: PeerInfo[] = node.peers()
  const status: NodeStatus = node.status()
  const peersFromStatus: readonly PeerStatus[] = status.peers
  const peerPaused: boolean = peersFromStatus[0]?.paused ?? false
  void peer
  void peers
  void peersFromStatus
  void peerPaused

  const events: AsyncIterable<NodeEvent> = node.events()
  for await (const event of events) {
    switch (event.type) {
      case 'connection': {
        const result: 'allowed' | 'denied' | 'not_published' = event.result
        void result
        break
      }
      case 'netmap_applied': {
        const mapVersion: number = event.version
        void mapVersion
        break
      }
      case 'path_changed': {
        const path: string | null = event.path
        const fallbackReason: FallbackReason | undefined = event.fallbackReason
        void path
        void fallbackReason
        break
      }
      case 'udp_drop': {
        const dropPeer: string | null = event.peer
        const dropPort: number | null = event.port
        void dropPeer
        void dropPort
        break
      }
      case 'shutdown_incomplete': {
        const undelivered: number = event.undeliveredBytes
        const streams: number = event.streams
        void undelivered
        void streams
        break
      }
      case 'control': {
        void event.state
        break
      }
      case 'netmap_rejected': {
        const hint: string = event.error.hint
        void hint
        break
      }
      case 'ingress': {
        const source: string = event.source
        void source
        break
      }
    }
  }

  // @ts-expect-error a port is a number
  await node.listen('8000')
  // @ts-expect-error the target comes before the port
  await node.dial(5432, 'db')

  await node.shutdown()
  const packageVersion: string = version
  void packageVersion
}

void useApi
