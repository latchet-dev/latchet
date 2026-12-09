// A tiny agent loop that talks to an OpenAI-compatible endpoint.
import { up } from 'latchet'

const node = await up({ name: 'agent', stateDir: '/tmp/latchet-state-agent' })
// 127.0.0.1:18080 reaches llm:8080 inside the network.
const forward = await node.forward(18080, 'llm', 8080)
const endpoint = 'http://127.0.0.1:18080/v1/chat/completions'

async function ask(prompt) {
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'local', messages: [{ role: 'user', content: prompt }] }),
  })
  const body = await response.json()
  return body.choices[0].message.content
}

ask('hello').then(async (answer) => {
  console.log(answer)
  forward.close()
  await node.shutdown()
})
