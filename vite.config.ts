import { defineConfig, type Plugin, type PreviewServer, type ViteDevServer } from 'vite';
import { readFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';

/**
 * Local stand-in for Vercel: serves /api/* through the same handlers (with
 * the in-memory store) and, in preview, applies the exact headers from
 * vercel.json so end-to-end tests run under the production CSP.
 */
function vercelLocal(): Plugin {
  const config = JSON.parse(readFileSync(new URL('./vercel.json', import.meta.url), 'utf8')) as {
    headers: { source: string; headers: { key: string; value: string }[] }[];
  };
  const globalHeaders = config.headers.find((h) => h.source === '/(.*)')!.headers;

  async function toRequest(req: IncomingMessage): Promise<Request> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
    const body = chunks.length && req.method !== 'GET' && req.method !== 'HEAD' ? Buffer.concat(chunks) : undefined;
    return new Request(`http://${req.headers.host}${req.url}`, { method: req.method, headers, body });
  }

  function install(server: ViteDevServer | PreviewServer, withHeaders: boolean) {
    process.env.CINDER_INSECURE_DEV_COOKIES = '1';
    server.middlewares.use(async (req: IncomingMessage, res: ServerResponse, next: () => void) => {
      const url = req.url ?? '/';
      if (withHeaders) for (const h of globalHeaders) res.setHeader(h.key, h.value);
      if (!url.startsWith('/api/')) {
        if (/^\/(p|p\/[^/.]+|admin|about)\/?(\?.*)?$/.test(url)) req.url = '/index.html';
        return next();
      }
      const { route } = await import('./lib/handlers.js');
      const response = await route(await toRequest(req));
      res.statusCode = response.status;
      response.headers.forEach((v, k) => res.setHeader(k, v));
      res.end(Buffer.from(await response.arrayBuffer()));
    });
  }

  return {
    name: 'vercel-local',
    configureServer: (s) => install(s, false),
    configurePreviewServer: (s) => install(s, true),
  };
}

export default defineConfig({
  plugins: [vercelLocal()],
  build: {
    target: 'es2022',
    sourcemap: false,
    modulePreload: { polyfill: false },
    // Big grammars (C++, Emacs Lisp) load only when a paste uses them.
    chunkSizeWarningLimit: 1000,
  },
});
