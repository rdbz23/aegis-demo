import assert from 'node:assert/strict';
import http from 'node:http';
import net, { type AddressInfo } from 'node:net';
import { after, before, describe, it, mock } from 'node:test';
import type { Impit } from 'impit';
import { AegisApiServer } from '../src/api/server.js';
import { deliverWebhook } from '../src/integrations/webhook.js';
import { AegisNetworkClient } from '../src/network/client.js';
import { AegisEgressProxy } from '../src/network/egress-proxy.js';
import { assertSafePublicUrl, isPrivateIp, SsrfBlockedError } from '../src/network/ssrf.js';
import { getBrowserProfile } from '../src/profile/profiles.js';
import { detectCloaking } from '../src/telemetry/cloaking.js';

describe('Phase 8 Network Security (SSRF guard & hard budgets)', () => {
  let server: http.Server;
  let baseUrl: string;
  const profile = getBrowserProfile('chrome-win');

  before(async () => {
    server = http.createServer((req, res) => {
      const url = req.url ?? '/';
      if (url === '/redirect-imds') {
        res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      if (url === '/redirect-loopback') {
        res.writeHead(302, { Location: 'http://127.0.0.1:1/' });
        res.end();
        return;
      }
      if (url === '/oversized') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        const chunk = Buffer.alloc(32 * 1024, 'A');
        let remaining = 64; // 64 * 32 KiB = 2 MiB
        let closed = false;
        res.on('close', () => {
          closed = true;
        });
        const pump = () => {
          while (remaining > 0 && !closed && !res.destroyed) {
            remaining--;
            if (!res.write(chunk)) {
              res.once('drain', pump);
              return;
            }
          }
          if (!closed && !res.destroyed) res.end();
        };
        pump();
        return;
      }
      if (url === '/ok') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><head><title>OK</title></head><body>ok</body></html>');
        return;
      }
      if (url === '/echo-headers') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(req.headers));
        return;
      }
      if (url === '/webhook-redirect') {
        res.writeHead(307, { Location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });
  });

  it('assertSafePublicUrl blocks all private, loopback, link-local, CGNAT, IPv6, IPv4-mapped, and non-HTTP URLs', async () => {
    const blockedUrls = [
      'http://127.0.0.1/',
      'http://10.0.0.1/',
      'http://172.16.0.1/',
      'http://192.168.1.1/',
      'http://169.254.169.254/latest/meta-data/',
      'http://100.64.0.1/',
      'http://[::1]/',
      'http://[fe80::1]/',
      'http://[fc00::1]/',
      'http://[::ffff:169.254.169.254]/',
      'http://[::ffff:7f00:1]/',
      'file:///etc/passwd',
    ];

    for (const target of blockedUrls) {
      await assert.rejects(
        () => assertSafePublicUrl(target),
        (err: unknown) => err instanceof SsrfBlockedError && err.name === 'SsrfBlockedError',
        `Expected SsrfBlockedError for ${target}`,
      );
    }

    // Public IP literals pass
    assert.equal(isPrivateIp('8.8.8.8'), false);
    assert.equal(isPrivateIp('1.1.1.1'), false);
    assert.equal(isPrivateIp('2606:4700:4700::1111'), false);
    assert.equal(isPrivateIp('::ffff:8.8.8.8'), false);
    await assertSafePublicUrl('https://93.184.216.34/');

    // allowPrivateNet skips IP check but still rejects non-HTTP(S)
    await assertSafePublicUrl('http://127.0.0.1/', { allowPrivateNet: true });
    await assert.rejects(
      () => assertSafePublicUrl('file:///etc/passwd', { allowPrivateNet: true }),
      SsrfBlockedError,
    );
  });

  it('AegisNetworkClient with blockPrivateNet: true blocks direct loopback and 302 redirects to IMDS/loopback', async () => {
    const client = new AegisNetworkClient({
      profile,
      blockPrivateNet: true,
    });

    await assert.rejects(() => client.fetch(`${baseUrl}/ok`), SsrfBlockedError);

    // Verify 3xx redirect hop SSRF enforcement using a local mock Impit transport
    for (const redirectTarget of ['http://169.254.169.254/latest/meta-data/', 'http://127.0.0.1:1/']) {
      let fetchCalls = 0;
      const mockImpit = {
        async fetch() {
          fetchCalls++;
          return {
            status: 302,
            statusText: 'Found',
            headers: new Headers({ location: redirectTarget }),
            abort() {},
          };
        },
      } as unknown as Impit;

      const redirectClient = new AegisNetworkClient({
        profile,
        blockPrivateNet: true,
        sharedImpit: mockImpit,
      });

      await assert.rejects(
        () => redirectClient.fetch('http://93.184.216.34/start'),
        SsrfBlockedError,
      );
      assert.equal(fetchCalls, 1, 'must block redirect target before issuing second request');
    }
  });

  it('AegisNetworkClient aborts oversized streaming response cleanly when exceeding maxResponseBytes', async () => {
    const client = new AegisNetworkClient({
      profile,
      blockPrivateNet: false,
      maxResponseBytes: 64 * 1024,
    });

    await assert.rejects(
      () => client.fetch(`${baseUrl}/oversized`),
      /maxResponseBytes/,
    );
  });

  it('AegisNetworkClient enforces maxRequests budget', async () => {
    const client = new AegisNetworkClient({
      profile,
      blockPrivateNet: false,
      maxRequests: 2,
    });

    const r1 = await client.fetch(`${baseUrl}/ok`);
    assert.equal(r1.status, 200);
    const r2 = await client.fetch(`${baseUrl}/ok`);
    assert.equal(r2.status, 200);

    await assert.rejects(
      () => client.fetch(`${baseUrl}/ok`),
      /maximum request budget/i,
    );
  });

  it('AegisApiServer defaults to allowPrivateNet: false and returns 400 on IMDS and loopback targets', async () => {
    const api = new AegisApiServer({
      host: '127.0.0.1',
      port: 0,
      hybridOptions: { workers: 1 },
    });
    const info = await api.start();

    try {
      const imdsRes = await fetch(`${info.baseUrl}/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' }),
      });
      assert.equal(imdsRes.status, 400);
      const imdsBody = (await imdsRes.json()) as { error: string };
      assert.match(imdsBody.error, /private IP/i);

      const loopbackRes = await fetch(`${info.baseUrl}/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: `${baseUrl}/ok` }),
      });
      assert.equal(loopbackRes.status, 400);

      const scanRes = await fetch(`${info.baseUrl}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ urls: ['http://169.254.169.254/latest/meta-data/'] }),
      });
      assert.equal(scanRes.status, 400);
    } finally {
      await api.close();
    }
  });

  it('AegisEgressProxy pins DNS on a single lookup and prevents TOCTOU rebinding', async () => {
    const echoServer = net.createServer((sock) => {
      sock.once('data', (chunk) => {
        sock.end(`ECHO:${chunk.toString('utf8')}`);
      });
    });
    await new Promise<void>((resolve) => echoServer.listen(0, '127.0.0.1', resolve));
    const echoPort = (echoServer.address() as AddressInfo).port;

    let lookupCalls = 0;
    const proxy = new AegisEgressProxy({
      lookup: async () => {
        lookupCalls++;
        // Call #1 returns a public IP; call #2 would rebind to AWS IMDS
        return lookupCalls === 1
          ? [{ address: '93.184.216.34' }]
          : [{ address: '169.254.169.254' }];
      },
    });
    const proxyUrl = new URL(await proxy.start());

    const connectedHosts: string[] = [];
    const origConnect = net.connect;
    const connectMock = mock.method(net, 'connect', (...args: unknown[]) => {
      const opts = args[0] as net.NetConnectOpts & { host?: string };
      if (opts && typeof opts === 'object' && opts.host === '93.184.216.34') {
        connectedHosts.push(opts.host);
        return origConnect({ host: '127.0.0.1', port: echoPort }, args[1] as () => void);
      }
      return (origConnect as (...a: unknown[]) => net.Socket)(...args);
    });

    try {
      const response = await new Promise<string>((resolve, reject) => {
        const req = http.request({
          host: proxyUrl.hostname,
          port: Number(proxyUrl.port),
          method: 'CONNECT',
          path: 'rebind.test:443',
        });
        req.on('connect', (res, socket) => {
          assert.equal(res.statusCode, 200);
          let buf = '';
          socket.on('data', (d) => {
            buf += d.toString('utf8');
          });
          socket.on('end', () => resolve(buf));
          socket.on('error', reject);
          socket.write('PING');
        });
        req.on('error', reject);
        req.end();
      });

      assert.equal(response, 'ECHO:PING');
      assert.equal(lookupCalls, 1, 'proxy must perform exactly one DNS lookup');
      assert.deepEqual(connectedHosts, ['93.184.216.34']);

      // A second request hits call #2 (rebound to 169.254.169.254) and must be rejected with 403
      const blockedStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request({
          host: proxyUrl.hostname,
          port: Number(proxyUrl.port),
          method: 'CONNECT',
          path: 'rebind.test:443',
        });
        req.on('connect', (res, socket) => {
          socket.destroy();
          resolve(res.statusCode ?? 0);
        });
        req.on('error', reject);
        req.end();
      });
      assert.equal(blockedStatus, 403);
      assert.equal(lookupCalls, 2);
    } finally {
      connectMock.mock.restore();
      await proxy.close();
      await new Promise<void>((resolve) => echoServer.close(() => resolve()));
    }
  });

  it('AegisEgressProxy blocks CONNECT 169.254.169.254:443 and GET http://127.0.0.1/ with 403', async () => {
    const proxy = new AegisEgressProxy();
    const proxyUrl = new URL(await proxy.start());

    try {
      const connectStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request({
          host: proxyUrl.hostname,
          port: Number(proxyUrl.port),
          method: 'CONNECT',
          path: '169.254.169.254:443',
        });
        req.on('connect', (res, socket) => {
          socket.destroy();
          resolve(res.statusCode ?? 0);
        });
        req.on('error', reject);
        req.end();
      });
      assert.equal(connectStatus, 403);

      const getStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: proxyUrl.hostname,
            port: Number(proxyUrl.port),
            method: 'GET',
            path: 'http://127.0.0.1/',
            headers: { Host: '127.0.0.1' },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(getStatus, 403);
    } finally {
      await proxy.close();
    }
  });

  it('AegisNetworkClient sends default extraHeaders and allows per-request overrides', async () => {
    const client = new AegisNetworkClient({
      profile,
      blockPrivateNet: false,
      extraHeaders: {
        'X-Aegis-Token': 'secret-123',
        'X-Override-Me': 'default-val',
      },
    });

    const res = await client.fetch(`${baseUrl}/echo-headers`, {
      headers: { 'x-override-me': 'request-val' },
    });
    assert.equal(res.status, 200);
    const echoed = JSON.parse(res.body) as Record<string, string>;
    assert.equal(echoed['x-aegis-token'], 'secret-123');
    assert.equal(echoed['x-override-me'], 'request-val');
  });

  it('blocks IPv6 special ranges, special-use IPv4, and leading-zero IPv4 literals', async () => {
    const privateIps = [
      '::127.0.0.1',
      '64:ff9b::127.0.0.1',
      '64:ff9b:1::1',
      '2002:7f00:0001::1',
      'fec0::1',
      '2001:db8::1',
      '100::1',
      '::ffff:0:127.0.0.1',
      '012.0.0.1',
      '192.0.2.1',
      '198.18.0.1',
      '203.0.113.1',
    ];
    for (const ip of privateIps) {
      assert.equal(isPrivateIp(ip), true, `Expected isPrivateIp(${ip}) === true`);
    }
    await assert.rejects(() => assertSafePublicUrl('http://012.0.0.1/'), SsrfBlockedError);
    await assert.rejects(() => assertSafePublicUrl('http://[64:ff9b::127.0.0.1]/'), SsrfBlockedError);
    await assert.rejects(() => assertSafePublicUrl('http://[2002:7f00:0001::1]/'), SsrfBlockedError);
    await assert.rejects(() => assertSafePublicUrl('http://[fec0::1]/'), SsrfBlockedError);
    await assert.rejects(() => assertSafePublicUrl('http://[2001:db8::1]/'), SsrfBlockedError);
  });

  it('AegisEgressProxy strips Proxy-Authorization, blocks GET https:// downgrade, returns 400 on malformed CONNECT, and generic Forbidden on 403', async () => {
    const serverPort = (server.address() as AddressInfo).port;
    const proxy = new AegisEgressProxy({
      lookup: async () => [{ address: '93.184.216.34' }],
    });
    const proxyUrl = new URL(await proxy.start());

    const origConnect = net.connect;
    const origAgentCreate = http.globalAgent.createConnection.bind(http.globalAgent);
    const agentMock = mock.method(
      http.globalAgent,
      'createConnection',
      (opts: net.NetConnectOpts & { host?: string }, cb?: () => void) => {
        if (opts && typeof opts === 'object' && opts.host === '93.184.216.34') {
          return origConnect({ host: '127.0.0.1', port: serverPort }, cb);
        }
        return origAgentCreate(opts, cb);
      },
    );

    try {
      // 1. Strip Proxy-Authorization and Connection-listed hop-by-hop headers
      const echoBody = await new Promise<string>((resolve, reject) => {
        const req = http.request(
          {
            host: proxyUrl.hostname,
            port: Number(proxyUrl.port),
            method: 'GET',
            path: `http://example.test:${serverPort}/echo-headers`,
            headers: {
              Host: `example.test:${serverPort}`,
              'Proxy-Authorization': 'Basic c2VjcmV0',
              Connection: 'x-hop-secret',
              'X-Hop-Secret': 'drop-me',
              'X-Keep': 'yes',
            },
          },
          (res) => {
            assert.equal(res.statusCode, 200);
            let data = '';
            res.on('data', (c) => {
              data += c.toString('utf8');
            });
            res.on('end', () => resolve(data));
          },
        );
        req.on('error', reject);
        req.end();
      });
      const echoed = JSON.parse(echoBody) as Record<string, string>;
      assert.equal(echoed['proxy-authorization'], undefined);
      assert.equal(echoed['x-hop-secret'], undefined);
      assert.equal(echoed['x-keep'], 'yes');
      assert.equal(echoed.host, `example.test:${serverPort}`);

      // 2. Reject GET https:// downgrade with 403 and generic 'Forbidden' body
      const httpsDowngrade = await new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = http.request(
          {
            host: proxyUrl.hostname,
            port: Number(proxyUrl.port),
            method: 'GET',
            path: 'https://example.test/',
            headers: { Host: 'example.test' },
          },
          (res) => {
            let body = '';
            res.on('data', (c) => {
              body += c.toString('utf8');
            });
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(httpsDowngrade.status, 403);
      assert.equal(httpsDowngrade.body, 'Forbidden');

      // 3. Reject private IP with generic 'Forbidden' body (no IP/message leak)
      const privateRes = await new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = http.request(
          {
            host: proxyUrl.hostname,
            port: Number(proxyUrl.port),
            method: 'GET',
            path: 'http://127.0.0.1/',
            headers: { Host: '127.0.0.1' },
          },
          (res) => {
            let body = '';
            res.on('data', (c) => {
              body += c.toString('utf8');
            });
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
          },
        );
        req.on('error', reject);
        req.end();
      });
      assert.equal(privateRes.status, 403);
      assert.equal(privateRes.body, 'Forbidden');

      // 4. Malformed CONNECT [::1 returns 400 Bad Request
      const rawConnectResp = await new Promise<string>((resolve, reject) => {
        const sock = origConnect({ host: proxyUrl.hostname, port: Number(proxyUrl.port) }, () => {
          sock.write('CONNECT [::1 HTTP/1.1\r\nHost: [::1\r\n\r\n');
        });
        let data = '';
        sock.on('data', (c) => {
          data += c.toString('utf8');
        });
        sock.on('end', () => resolve(data));
        sock.on('error', reject);
      });
      assert.match(rawConnectResp, /^HTTP\/1\.1 400 Bad Request/);
    } finally {
      agentMock.mock.restore();
      await proxy.close();
    }
  });

  it('deliverWebhook rejects 307 redirect to IMDS/loopback', async () => {
    const result = await deliverWebhook(
      `${baseUrl}/webhook-redirect`,
      { event: 'test' },
      { secret: 'whsec_test', retries: 0, allowPrivateNet: true },
    );
    assert.equal(result.ok, false);
    assert.equal(result.status, 0);
  });

  it('detectCloaking with blockPrivateNet: true blocks 302 redirect to IMDS/loopback', async () => {
    let fetchCalls = 0;
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async () => {
      fetchCalls++;
      return new Response(null, {
        status: 302,
        headers: { location: 'http://169.254.169.254/latest/meta-data/' },
      });
    }) as typeof fetch;

    try {
      await assert.rejects(
        () => detectCloaking('http://93.184.216.34/start', { blockPrivateNet: true }),
        SsrfBlockedError,
      );
      assert.equal(fetchCalls, 1, 'must block 302 redirect target before second fetch');
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
