// A small item service; the agent-kit fixture starts from this file.
'use strict'

const express = require('express')

const app = express()
app.use(express.json())

const items = [
  { id: 1, name: 'first item' },
  { id: 2, name: 'second item' },
]

app.get('/health', (request, response) => {
  response.json({ ok: true, service: 'express-service' })
})

app.get('/items', (request, response) => {
  response.json(items)
})

app.post('/items', (request, response) => {
  const name = String(request.body && request.body.name ? request.body.name : '').trim()
  if (!name) {
    response.status(400).json({ error: 'an item needs a name' })
    return
  }
  const created = { id: items.length + 1, name }
  items.push(created)
  response.status(201).json(created)
})

const port = Number(process.env.PORT || 8000)
app.listen(port, '127.0.0.1', () => {
  process.stdout.write('listening on 127.0.0.1:' + port + '\n')
})
