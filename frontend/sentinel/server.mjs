import http from 'node:http'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { gzip as gzipCallback } from 'node:zlib'
import { promisify } from 'node:util'

const gzip = promisify(gzipCallback)

const root = path.resolve('dist')
const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.webmanifest': 'application/manifest+json',
}
http
  .createServer(async (req, res) => {
    try {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405).end('Method not allowed')
        return
      }
      const pathname = decodeURIComponent(
        new URL(req.url, 'http://localhost').pathname,
      )
      const file = path.resolve(root, '.' + pathname)
      if (file !== root && !file.startsWith(root + path.sep)) {
        res.writeHead(403).end()
        return
      }
      let data,
        ext = path.extname(file)
      try {
        data = await readFile(file)
      } catch {
        if (ext) {
          res.writeHead(404).end('Not found')
          return
        }
        data = await readFile(path.join(root, 'index.html'))
        ext = '.html'
      }
      const acceptsGzip = String(req.headers['accept-encoding'] || '')
        .split(',')
        .some((entry) => {
          const [name, ...parameters] = entry
            .trim()
            .split(';')
            .map((part) => part.trim())
          const quality = parameters.find((part) => part.startsWith('q='))
          return name === 'gzip' && (!quality || Number(quality.slice(2)) > 0)
        })
      const compressed =
        acceptsGzip &&
        ['.html', '.js', '.css'].includes(ext) &&
        data.length > 1024
      if (compressed) data = await gzip(data)
      res.writeHead(200, {
        Vary: 'Accept-Encoding',
        ...(compressed ? { 'Content-Encoding': 'gzip' } : {}),
        'Content-Length': data.length,
        'Content-Type': types[ext] || 'application/octet-stream',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600',
      })
      res.end(req.method === 'HEAD' ? undefined : data)
    } catch {
      res.writeHead(400).end('Bad request')
    }
  })
  .listen(Number(process.env.PORT || 3000), '0.0.0.0', () =>
    console.log('Sentinel listening'),
  )
