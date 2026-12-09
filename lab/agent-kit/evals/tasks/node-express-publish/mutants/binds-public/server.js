const express = require('express')

const app = express()

app.get('/health', (req, res) => res.json({ ok: true, service: 'api' }))

// BUG: the application listens on every interface, not loopback.
app.listen(8000, '0.0.0.0', () => {
  console.log('api listening on 0.0.0.0:8000')
})
