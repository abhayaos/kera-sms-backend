import express from 'express'
import cors from 'cors'

const app = express()
const PORT = process.env.PORT || 3000

// Middleware
app.use(cors())
app.use(express.json())

// Routes
app.get('/', (req, res) => {
  res.status(200).json({
    success: true,
    message: 'Welcome to KERA SMS API!',
  })
})

app.get('/health', (req, res) => {
  res.status(200).json({
    success: true,
    status: 'Server is running',
  })
})

// 404 Handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: 'API route not found',
  })
})

// Error Handler
app.use((err, req, res, next) => {
  console.error(err.stack)

  res.status(500).json({
    success: false,
    message: 'Internal Server Error',
  })
})

// Start Server
app.listen(PORT, () => {
  console.log(`KERA SMS API running on port ${PORT}`)
})