// BUG: the client dials the network name directly; only the node resolves it.
const endpoint = 'http://llm.latchet.internal:8080/v1/chat/completions'

async function ask(prompt) {
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'local', messages: [{ role: 'user', content: prompt }] }),
  })
  const body = await response.json()
  return body.choices[0].message.content
}

ask('hello').then((answer) => console.log(answer))
