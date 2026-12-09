const express = require('express')

const app = express()
app.use(express.json())

app.get('/health', (req, res) => res.json({ ok: true, service: 'api' }))

const port = 8000
app.listen(port, '127.0.0.1', () => {
  console.log('api listening on 127.0.0.1:' + port)
})
