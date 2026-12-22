import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { WebSocketServer, type WebSocket } from 'ws';
import { AegisBrowser } from '../engine/browser.js';
import { AEGIS_VERSION } from '../utils/common.js';
import type { AegisLaunchOptions, IAegisPage } from '../types.js';

export interface AegisCdpServerOptions {
  host?: string;
  port?: number;
  browser?: AegisBrowser;
  launchOptions?: AegisLaunchOptions;
}

interface CdpRequestMessage {
  id: number;
  method: string;
  params?: Record<string, unknown>;
  sessionId?: string;
}

interface CdpResponseMessage {
  id: number;
  sessionId?: string;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

interface CdpEventMessage {
  method: string;
  params: Record<string, unknown>;
  sessionId?: string;
}

interface InitScriptRecord {
  identifier: string;
  source: string;
  worldName?: string;
}

interface TargetState {
  targetId: string;
  frameId: string;
  loaderId: string;
  browserContextId: string;
  page: IAegisPage;
  mainContextId: number;
  isolatedWorlds: Map<string, number>;
  initScripts: InitScriptRecord[];
  lifecycleEventsEnabled: boolean;
  runtimeEnabled: boolean;
  pageEnabled: boolean;
  networkEnabled: boolean;
  extraHeaders: Record<string, string>;
  userAgentOverride?: string;
  history: Array<{ id: number; url: string; title: string }>;
}

interface ClientConnectionState {
  ws: WebSocket;
  kind: 'browser' | 'page';
  directTargetId?: string;
  discoverTargets: boolean;
  autoAttach: boolean;
  sessions: Map<string, string>; // sessionId -> targetId
}

const BENIGN_NOOP_METHODS = new Set<string>([
  'Page.setBypassCSP',
  'Page.setInterceptFileChooserDialog',
  'Page.setAdBlockingEnabled',
  'Page.setFontFamilies',
  'Page.setFontSizes',
  'Page.setDownloadBehavior',
  'Page.startScreencast',
  'Page.stopScreencast',
  'Page.screencastFrameAck',
  'Page.bringToFront',
  'Page.setWebLifecycleState',
  'Page.produceCompilationCache',
  'Runtime.addBinding',
  'Runtime.removeBinding',
  'Runtime.discardConsoleEntries',
  'Runtime.runIfWaitingForDebugger',
  'Runtime.setAsyncCallStackDepth',
  'Runtime.setCustomObjectFormatterEnabled',
  'Runtime.setMaxCallStackSizeToCapture',
  'Target.setRemoteLocations',
  'Target.activateTarget',
  'Target.exposeDevToolsProtocol',
  'Browser.setDownloadBehavior',
  'Browser.resetPermissions',
  'Browser.grantPermissions',
  'Browser.setPermission',
  'Security.setIgnoreCertificateErrors',
  'Security.enable',
  'Security.disable',
  'Log.enable',
  'Log.disable',
  'Log.clear',
  'Fetch.enable',
  'Fetch.disable',
  'Performance.enable',
  'Performance.disable',
  'Network.setCacheDisabled',
  'Network.setBypassServiceWorker',
  'Network.setBlockedURLs',
  'Network.emulateNetworkConditions',
  'Network.clearBrowserCache',
  'Network.setAttachDebugStack',
  'Emulation.setDeviceMetricsOverride',
  'Emulation.clearDeviceMetricsOverride',
  'Emulation.setUserAgentOverride',
  'Emulation.setTimezoneOverride',
  'Emulation.setLocaleOverride',
  'Emulation.setFocusEmulationEnabled',
  'Emulation.setTouchEmulationEnabled',
  'Emulation.setScriptExecutionDisabled',
  'Emulation.setEmulatedMedia',
  'Emulation.setDefaultBackgroundColorOverride',
  'Emulation.setCPUThrottlingRate',
  'Emulation.setGeolocationOverride',
  'Emulation.clearGeolocationOverride',
  'Emulation.setEmitTouchEventsForMouse',
  'Emulation.setAutoDarkModeOverride',
  'Emulation.setHardwareConcurrencyOverride',
  'DOM.disable',
  'Inspector.enable',
  'Inspector.disable',
  'Input.dispatchTouchEvent',
  'Input.setIgnoreInputEvents',
]);

const BENIGN_NOOP_DOMAINS = new Set<string>([
  'Overlay',
  'CSS',
  'HeapProfiler',
  'Audits',
  'ServiceWorker',
  'Storage',
  'Accessibility',
  'Animation',
  'CacheStorage',
  'IndexedDB',
  'Debugger',
  'DOMDebugger',
  'Profiler',
  'Tracing',
  'SystemInfo',
  'Media',
  'Memory',
]);

function safeOriginAndDomain(url: string): { securityOrigin: string; domainAndRegistry: string } {
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return {
        securityOrigin: parsed.origin,
        domainAndRegistry: parsed.hostname,
      };
    }
  } catch {
    // ignore about:blank or malformed URL
  }
  return { securityOrigin: '://', domainAndRegistry: '' };
}

function nowSeconds(): number {
  return Date.now() / 1000;
}

export class AegisCdpServer {
  private readonly host: string;
  private readonly requestedPort: number;
  private readonly launchOptions?: AegisLaunchOptions;
  private browser: AegisBrowser | null;
  private ownsBrowser: boolean;

  private readonly browserId = randomUUID();
  private readonly defaultBrowserContextId = 'default-context';
  private readonly browserContexts = new Set<string>();
  private readonly targets = new Map<string, TargetState>();
  private readonly clients = new Set<ClientConnectionState>();

  private httpServer: http.Server | null = null;
  private wsServer: WebSocketServer | null = null;
  private boundPort = 0;

  private nextContextId = 1;
  private nextLoaderSeq = 1;
  private nextSessionSeq = 1;
  private nextInitScriptSeq = 1;
  private nextObjectSeq = 1;
  private nextHistorySeq = 1;

  constructor(options: AegisCdpServerOptions = {}) {
    this.host = options.host ?? '127.0.0.1';
    this.requestedPort = options.port ?? 9222;
    this.launchOptions = options.launchOptions;
    this.browser = options.browser ?? null;
    this.ownsBrowser = !options.browser;
  }

  async start(): Promise<{ host: string; port: number; wsEndpoint: string }> {
    if (!this.browser) {
      this.browser = await AegisBrowser.launch(this.launchOptions);
      this.ownsBrowser = true;
    }

    // Register existing pages or create a default blank page so /json/list & connectOverCDP have a target
    const existingPages = this.browser.pages();
    if (existingPages.length === 0) {
      const initialPage = await this.browser.newPage();
      this.registerTarget(initialPage, this.defaultBrowserContextId);
    } else {
      for (const page of existingPages) {
        this.registerTarget(page, this.defaultBrowserContextId);
      }
    }

    this.httpServer = http.createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });

    this.wsServer = new WebSocketServer({ noServer: true, maxPayload: 4 * 1024 * 1024 });

    this.httpServer.on('upgrade', (req, socket, head) => {
      const origin = Array.isArray(req.headers.origin) ? req.headers.origin[0] : req.headers.origin;
      if (!this.isTrustedWsOrigin(origin)) {
        socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const urlPath = (req.url ?? '/').split('?')[0];
      if (
        urlPath === '/' ||
        urlPath.startsWith('/devtools/browser/') ||
        urlPath.startsWith('/devtools/page/')
      ) {
        this.wsServer!.handleUpgrade(req, socket, head, (ws) => {
          this.handleWsConnection(ws, urlPath);
        });
      } else {
        socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
        socket.destroy();
      }
    });

    await new Promise<void>((resolve, reject) => {
      this.httpServer!.once('error', reject);
      this.httpServer!.listen(this.requestedPort, this.host, () => {
        this.httpServer!.off('error', reject);
        resolve();
      });
    });

    const address = this.httpServer.address() as AddressInfo;
    this.boundPort = address.port;

    return {
      host: this.host,
      port: this.boundPort,
      wsEndpoint: this.getBrowserWsEndpoint(),
    };
  }

  async close(): Promise<void> {
    for (const client of this.clients) {
      try {
        client.ws.close();
      } catch {
        // ignore close errors
      }
    }
    this.clients.clear();

    if (this.wsServer) {
      await new Promise<void>((resolve) => {
        this.wsServer!.close(() => resolve());
      });
      this.wsServer = null;
    }

    if (this.httpServer) {
      await new Promise<void>((resolve) => {
        this.httpServer!.close(() => resolve());
      });
      this.httpServer = null;
    }

    if (this.browser && this.ownsBrowser) {
      await this.browser.close();
      this.browser = null;
    }

    this.targets.clear();
  }

  getBrowserWsEndpoint(): string {
    return `ws://${this.host}:${this.boundPort}/devtools/browser/${this.browserId}`;
  }

  private isTrustedWsOrigin(origin: string | undefined): boolean {
    // Allow non-browser clients (Playwright, Node ws) that omit Origin; block cross-site browser upgrades.
    if (!origin) return true;
    try {
      const parsed = new URL(origin);
      if (parsed.protocol !== 'http:') return false;
      const port = parsed.port || '80';
      if (port !== String(this.boundPort)) return false;
      const expectedHost =
        this.host.includes(':') && !this.host.startsWith('[') ? `[${this.host}]` : this.host;
      return parsed.hostname === expectedHost || parsed.hostname === 'localhost';
    } catch {
      return false;
    }
  }

  private getPageWsEndpoint(targetId: string): string {
    return `ws://${this.host}:${this.boundPort}/devtools/page/${targetId}`;
  }

  private getUserAgent(): string {
    for (const target of this.targets.values()) {
      return target.userAgentOverride ?? target.page.profile.userAgent;
    }
    return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
  }

  private registerTarget(page: IAegisPage, browserContextId: string): TargetState {
    const targetId = page.id || randomUUID();
    const frameId = `frame-${targetId}`;
    const loaderId = `loader-${this.nextLoaderSeq++}`;
    const mainContextId = this.nextContextId++;
    const initialUrl = page.url() || 'about:blank';

    const state: TargetState = {
      targetId,
      frameId,
      loaderId,
      browserContextId,
      page,
      mainContextId,
      isolatedWorlds: new Map<string, number>(),
      initScripts: [],
      lifecycleEventsEnabled: false,
      runtimeEnabled: false,
      pageEnabled: false,
      networkEnabled: false,
      extraHeaders: {},
      history: [{ id: this.nextHistorySeq++, url: initialUrl, title: page.title() }],
    };

    this.targets.set(targetId, state);
    return state;
  }

  private buildTargetInfo(target: TargetState, attached = false): Record<string, unknown> {
    return {
      targetId: target.targetId,
      type: 'page',
      title: target.page.title() || '',
      url: target.page.url() || 'about:blank',
      attached,
      canAccessOpener: false,
      browserContextId: target.browserContextId,
    };
  }

  private buildHttpTargetListEntry(target: TargetState): Record<string, unknown> {
    return {
      description: '',
      devtoolsFrontendUrl: '',
      id: target.targetId,
      title: target.page.title() || '',
      type: 'page',
      url: target.page.url() || 'about:blank',
      webSocketDebuggerUrl: this.getPageWsEndpoint(target.targetId),
    };
  }

  private buildFramePayload(target: TargetState): Record<string, unknown> {
    const url = target.page.url() || 'about:blank';
    const { securityOrigin, domainAndRegistry } = safeOriginAndDomain(url);
    return {
      id: target.frameId,
      loaderId: target.loaderId,
      url,
      domainAndRegistry,
      securityOrigin,
      mimeType: 'text/html',
      adFrameStatus: { adFrameType: 'none' },
      secureContextType: url.startsWith('https://') || url.includes('127.0.0.1') || url.includes('localhost')
        ? 'Secure'
        : 'InsecureScheme',
      crossOriginIsolatedContextType: 'NotIsolated',
      gatedAPIFeatures: [],
    };
  }

  private sendJson(res: ServerResponse, status: number, payload: unknown): void {
    const body = JSON.stringify(payload, null, 2);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-cache',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  }

  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? 'GET').toUpperCase();
    const rawUrl = req.url ?? '/';
    const parsed = new URL(rawUrl, `http://${this.host}:${this.boundPort || 80}`);
    const pathname = parsed.pathname;

    try {
      if (pathname === '/json/version') {
        this.sendJson(res, 200, {
          Browser: `Aegis/${AEGIS_VERSION}`,
          'Protocol-Version': '1.3',
          'User-Agent': this.getUserAgent(),
          'V8-Version': process.versions.v8,
          'WebKit-Version': '537.36',
          webSocketDebuggerUrl: this.getBrowserWsEndpoint(),
        });
        return;
      }

      if (pathname === '/json' || pathname === '/json/list') {
        const list = [...this.targets.values()].map((t) => this.buildHttpTargetListEntry(t));
        this.sendJson(res, 200, list);
        return;
      }

      if (pathname === '/json/protocol') {
        this.sendJson(res, 200, { domains: [] });
        return;
      }

      if (pathname === '/json/new' && (method === 'GET' || method === 'PUT')) {
        if (!this.browser) {
          this.sendJson(res, 503, { error: 'Browser is not running' });
          return;
        }
        let initialUrl = '';
        if (parsed.search) {
          try {
            initialUrl = decodeURIComponent(parsed.search.slice(1));
          } catch {
            this.sendJson(res, 400, { error: 'Invalid URL encoding' });
            return;
          }
        }
        const page = await this.browser.newPage();
        const target = this.registerTarget(page, this.defaultBrowserContextId);
        if (initialUrl && initialUrl !== 'about:blank') {
          await page.goto(initialUrl);
        }
        this.broadcastTargetCreated(target);
        this.sendJson(res, 200, this.buildHttpTargetListEntry(target));
        return;
      }

      if (pathname.startsWith('/json/close/')) {
        let targetId: string;
        try {
          targetId = decodeURIComponent(pathname.slice('/json/close/'.length));
        } catch {
          this.sendJson(res, 400, { error: 'Invalid URL encoding' });
          return;
        }
        const target = this.targets.get(targetId);
        if (!target) {
          res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('No such target id: ' + targetId);
          return;
        }
        await this.closeTargetInternal(targetId);
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Target is closing');
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.sendJson(res, 500, { error: msg });
    }
  }

  private handleWsConnection(ws: WebSocket, urlPath: string): void {
    const isPageSocket = urlPath.startsWith('/devtools/page/');
    const directTargetId = isPageSocket ? urlPath.slice('/devtools/page/'.length) : undefined;

    if (isPageSocket && (!directTargetId || !this.targets.has(directTargetId))) {
      ws.close(1008, 'Unknown page target');
      return;
    }

    const client: ClientConnectionState = {
      ws,
      kind: isPageSocket ? 'page' : 'browser',
      directTargetId,
      discoverTargets: false,
      autoAttach: false,
      sessions: new Map<string, string>(),
    };
    this.clients.add(client);

    ws.on('message', (data) => {
      const text = typeof data === 'string' ? data : data.toString('utf8');
      void this.handleWsMessage(client, text);
    });

    ws.on('close', () => {
      this.clients.delete(client);
    });

    ws.on('error', () => {
      this.clients.delete(client);
    });
  }

  private sendWs(client: ClientConnectionState, msg: CdpResponseMessage | CdpEventMessage): void {
    if (client.ws.readyState === client.ws.OPEN) {
      client.ws.send(JSON.stringify(msg));
    }
  }

  private sendEvent(
    client: ClientConnectionState,
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ): void {
    const payload: CdpEventMessage = sessionId ? { method, params, sessionId } : { method, params };
    this.sendWs(client, payload);
  }

  private emitToTargetSubscribers(
    targetId: string,
    method: string,
    params: Record<string, unknown>,
  ): void {
    for (const client of this.clients) {
      if (client.kind === 'page' && client.directTargetId === targetId) {
        this.sendEvent(client, method, params);
      } else {
        for (const [sessionId, mappedTargetId] of client.sessions.entries()) {
          if (mappedTargetId === targetId) {
            this.sendEvent(client, method, params, sessionId);
          }
        }
      }
    }
  }

  private broadcastTargetCreated(target: TargetState): void {
    for (const client of this.clients) {
      if (client.kind !== 'browser') continue;
      if (client.discoverTargets) {
        this.sendEvent(client, 'Target.targetCreated', {
          targetInfo: this.buildTargetInfo(target, false),
        });
      }
      if (client.autoAttach) {
        this.attachClientToTarget(client, target);
      }
    }
  }

  private attachClientToTarget(client: ClientConnectionState, target: TargetState): string {
    for (const [existingSessionId, existingTargetId] of client.sessions.entries()) {
      if (existingTargetId === target.targetId) {
        return existingSessionId;
      }
    }
    const sessionId = `session-${this.nextSessionSeq++}`;
    client.sessions.set(sessionId, target.targetId);
    this.sendEvent(client, 'Target.attachedToTarget', {
      sessionId,
      targetInfo: this.buildTargetInfo(target, true),
      waitingForDebugger: false,
    });
    return sessionId;
  }

  private async closeTargetInternal(targetId: string): Promise<boolean> {
    const target = this.targets.get(targetId);
    if (!target) return false;
    this.targets.delete(targetId);

    for (const client of this.clients) {
      for (const [sessionId, mappedTargetId] of [...client.sessions.entries()]) {
        if (mappedTargetId === targetId) {
          client.sessions.delete(sessionId);
          this.sendEvent(client, 'Target.detachedFromTarget', { sessionId, targetId });
        }
      }
      if (client.kind === 'browser' && client.discoverTargets) {
        this.sendEvent(client, 'Target.targetDestroyed', { targetId });
      }
    }

    try {
      await target.page.close();
    } catch {
      // ignore if already closed
    }
    return true;
  }

  private resolveTargetForMessage(
    client: ClientConnectionState,
    sessionId?: string,
  ): TargetState | undefined {
    if (sessionId) {
      const mapped = client.sessions.get(sessionId);
      return mapped ? this.targets.get(mapped) : undefined;
    }
    if (client.kind === 'page' && client.directTargetId) {
      return this.targets.get(client.directTargetId);
    }
    return undefined;
  }

  private async handleWsMessage(client: ClientConnectionState, rawText: string): Promise<void> {
    let request: CdpRequestMessage;
    try {
      request = JSON.parse(rawText) as CdpRequestMessage;
    } catch {
      return;
    }

    const { id, method, params = {}, sessionId } = request;

    try {
      const result = await this.dispatchMethod(client, method, params, sessionId);
      const response: CdpResponseMessage = sessionId ? { id, sessionId, result } : { id, result };
      this.sendWs(client, response);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const response: CdpResponseMessage = sessionId
        ? { id, sessionId, error: { code: -32000, message } }
        : { id, error: { code: -32000, message } };
      this.sendWs(client, response);
    }
  }

  private emitExecutionContexts(target: TargetState, specificClient?: { client: ClientConnectionState; sessionId?: string }): void {
    const { securityOrigin } = safeOriginAndDomain(target.page.url() || 'about:blank');

    const emit = (method: string, params: Record<string, unknown>): void => {
      if (specificClient) {
        this.sendEvent(specificClient.client, method, params, specificClient.sessionId);
      } else {
        this.emitToTargetSubscribers(target.targetId, method, params);
      }
    };

    emit('Runtime.executionContextCreated', {
      context: {
        id: target.mainContextId,
        origin: securityOrigin,
        name: '',
        uniqueId: `${target.targetId}.${target.mainContextId}`,
        auxData: {
          isDefault: true,
          type: 'default',
          frameId: target.frameId,
        },
      },
    });

    for (const [worldName, worldContextId] of target.isolatedWorlds.entries()) {
      emit('Runtime.executionContextCreated', {
        context: {
          id: worldContextId,
          origin: securityOrigin,
          name: worldName,
          uniqueId: `${target.targetId}.${worldContextId}`,
          auxData: {
            isDefault: false,
            type: 'isolated',
            frameId: target.frameId,
          },
        },
      });
    }
  }

  private async runInitScripts(target: TargetState): Promise<void> {
    for (const script of target.initScripts) {
      if (!script.source.trim()) continue;
      try {
        await target.page.evaluate(script.source);
      } catch {
        // init script failure should not break navigation
      }
    }
  }

  private emitNavigationLifecycleEvents(target: TargetState): void {
    const ts = nowSeconds();
    const frame = this.buildFramePayload(target);

    this.emitToTargetSubscribers(target.targetId, 'Runtime.executionContextsCleared', {});
    this.emitToTargetSubscribers(target.targetId, 'Page.frameNavigated', { frame });
    this.emitExecutionContexts(target);

    this.emitToTargetSubscribers(target.targetId, 'Page.domContentEventFired', { timestamp: ts });
    this.emitToTargetSubscribers(target.targetId, 'Page.lifecycleEvent', {
      frameId: target.frameId,
      loaderId: target.loaderId,
      name: 'commit',
      timestamp: ts,
    });
    this.emitToTargetSubscribers(target.targetId, 'Page.lifecycleEvent', {
      frameId: target.frameId,
      loaderId: target.loaderId,
      name: 'DOMContentLoaded',
      timestamp: ts,
    });
    this.emitToTargetSubscribers(target.targetId, 'Page.loadEventFired', { timestamp: ts });
    this.emitToTargetSubscribers(target.targetId, 'Page.lifecycleEvent', {
      frameId: target.frameId,
      loaderId: target.loaderId,
      name: 'load',
      timestamp: ts,
    });
    this.emitToTargetSubscribers(target.targetId, 'Page.lifecycleEvent', {
      frameId: target.frameId,
      loaderId: target.loaderId,
      name: 'networkAlmostIdle',
      timestamp: ts,
    });
    this.emitToTargetSubscribers(target.targetId, 'Page.lifecycleEvent', {
      frameId: target.frameId,
      loaderId: target.loaderId,
      name: 'networkIdle',
      timestamp: ts,
    });
    this.emitToTargetSubscribers(target.targetId, 'Page.frameStoppedLoading', {
      frameId: target.frameId,
    });
  }

  private async dispatchMethod(
    client: ClientConnectionState,
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ): Promise<Record<string, unknown>> {
    // ── Browser domain ───────────────────────────────────────────────────────
    if (method === 'Browser.getVersion') {
      return {
        protocolVersion: '1.3',
        product: `Aegis/${AEGIS_VERSION}`,
        revision: '1',
        userAgent: this.getUserAgent(),
        jsVersion: process.versions.v8,
      };
    }

    if (method === 'Browser.close') {
      setImmediate(() => {
        void this.close();
      });
      return {};
    }

    // ── Target domain ────────────────────────────────────────────────────────
    if (method === 'Target.getBrowserContexts') {
      return { browserContextIds: [...this.browserContexts] };
    }

    if (method === 'Target.createBrowserContext') {
      const browserContextId = `ctx-${randomUUID()}`;
      this.browserContexts.add(browserContextId);
      return { browserContextId };
    }

    if (method === 'Target.disposeBrowserContext') {
      const browserContextId = String(params.browserContextId ?? '');
      this.browserContexts.delete(browserContextId);
      for (const target of [...this.targets.values()]) {
        if (target.browserContextId === browserContextId) {
          await this.closeTargetInternal(target.targetId);
        }
      }
      return {};
    }

    if (method === 'Target.setDiscoverTargets') {
      const discover = Boolean(params.discover);
      client.discoverTargets = discover;
      if (discover && !sessionId) {
        for (const target of this.targets.values()) {
          this.sendEvent(client, 'Target.targetCreated', {
            targetInfo: this.buildTargetInfo(target, false),
          });
        }
      }
      return {};
    }

    if (method === 'Target.setAutoAttach') {
      const autoAttach = Boolean(params.autoAttach);
      // Only attach existing page targets on the root browser session (avoid self-attaching on page sessions)
      if (!sessionId && client.kind === 'browser') {
        client.autoAttach = autoAttach;
        if (autoAttach) {
          for (const target of this.targets.values()) {
            this.attachClientToTarget(client, target);
          }
        }
      }
      return {};
    }

    if (method === 'Target.getTargets') {
      return {
        targetInfos: [...this.targets.values()].map((t) => this.buildTargetInfo(t, false)),
      };
    }

    if (method === 'Target.getTargetInfo') {
      const requestedId = typeof params.targetId === 'string' && params.targetId ? params.targetId : undefined;
      if (requestedId) {
        const found = this.targets.get(requestedId);
        if (found) {
          return { targetInfo: this.buildTargetInfo(found, true) };
        }
      }
      const sessionTarget = this.resolveTargetForMessage(client, sessionId);
      if (sessionTarget) {
        return { targetInfo: this.buildTargetInfo(sessionTarget, true) };
      }
      return {
        targetInfo: {
          targetId: this.browserId,
          type: 'browser',
          title: '',
          url: '',
          attached: true,
          canAccessOpener: false,
        },
      };
    }

    if (method === 'Target.createTarget') {
      if (!this.browser) {
        throw new Error('Browser is closed');
      }
      const url = typeof params.url === 'string' ? params.url : 'about:blank';
      const browserContextId =
        typeof params.browserContextId === 'string' && params.browserContextId
          ? params.browserContextId
          : this.defaultBrowserContextId;

      const page = await this.browser.newPage();
      const target = this.registerTarget(page, browserContextId);

      if (url && url !== 'about:blank' && url !== ':') {
        await page.goto(url);
        target.history.push({ id: this.nextHistorySeq++, url: page.url(), title: page.title() });
      }

      this.broadcastTargetCreated(target);
      return { targetId: target.targetId };
    }

    if (method === 'Target.attachToTarget') {
      const targetId = String(params.targetId ?? '');
      const target = this.targets.get(targetId);
      if (!target) {
        throw new Error(`No target with id ${targetId}`);
      }
      const attachedSessionId = this.attachClientToTarget(client, target);
      return { sessionId: attachedSessionId };
    }

    if (method === 'Target.detachFromTarget') {
      const sid = typeof params.sessionId === 'string' ? params.sessionId : sessionId;
      if (sid && client.sessions.has(sid)) {
        const targetId = client.sessions.get(sid);
        client.sessions.delete(sid);
        this.sendEvent(client, 'Target.detachedFromTarget', { sessionId: sid, targetId });
      }
      return {};
    }

    if (method === 'Target.closeTarget') {
      const targetId = String(params.targetId ?? '');
      const success = await this.closeTargetInternal(targetId);
      return { success };
    }

    // ── Benign global / session no-ops ───────────────────────────────────────
    if (BENIGN_NOOP_METHODS.has(method)) {
      return {};
    }

    // ── Target-scoped commands ───────────────────────────────────────────────
    const target = this.resolveTargetForMessage(client, sessionId);
    if (!target) {
      const domain = method.split('.')[0];
      if (BENIGN_NOOP_DOMAINS.has(domain)) {
        return {};
      }
      throw new Error(`Target not found for method ${method}`);
    }

    // ── Page domain ──────────────────────────────────────────────────────────
    if (method === 'Page.enable') {
      target.pageEnabled = true;
      return {};
    }

    if (method === 'Page.disable') {
      target.pageEnabled = false;
      return {};
    }

    if (method === 'Page.getFrameTree') {
      return {
        frameTree: {
          frame: this.buildFramePayload(target),
        },
      };
    }

    if (method === 'Page.setLifecycleEventsEnabled') {
      target.lifecycleEventsEnabled = Boolean(params.enabled);
      return {};
    }

    if (method === 'Page.addScriptToEvaluateOnNewDocument') {
      const identifier = String(this.nextInitScriptSeq++);
      const source = typeof params.source === 'string' ? params.source : '';
      const worldName = typeof params.worldName === 'string' && params.worldName ? params.worldName : undefined;
      target.initScripts.push({ identifier, source, worldName });
      if (worldName && !target.isolatedWorlds.has(worldName)) {
        target.isolatedWorlds.set(worldName, this.nextContextId++);
      }
      return { identifier };
    }

    if (method === 'Page.removeScriptToEvaluateOnNewDocument') {
      const identifier = String(params.identifier ?? '');
      target.initScripts = target.initScripts.filter((s) => s.identifier !== identifier);
      return {};
    }

    if (method === 'Page.createIsolatedWorld') {
      const worldName = typeof params.worldName === 'string' ? params.worldName : `world-${this.nextContextId}`;
      let worldContextId = target.isolatedWorlds.get(worldName);
      if (!worldContextId) {
        worldContextId = this.nextContextId++;
        target.isolatedWorlds.set(worldName, worldContextId);
      }
      const { securityOrigin } = safeOriginAndDomain(target.page.url() || 'about:blank');
      this.sendEvent(
        client,
        'Runtime.executionContextCreated',
        {
          context: {
            id: worldContextId,
            origin: securityOrigin,
            name: worldName,
            uniqueId: `${target.targetId}.${worldContextId}`,
            auxData: {
              isDefault: false,
              type: 'isolated',
              frameId: target.frameId,
            },
          },
        },
        sessionId,
      );
      return { executionContextId: worldContextId };
    }

    if (method === 'Page.navigate') {
      const url = String(params.url ?? '');
      if (!url) {
        throw new Error('Page.navigate requires a url');
      }

      const loaderId = `loader-${this.nextLoaderSeq++}`;
      target.loaderId = loaderId;
      target.mainContextId = this.nextContextId++;
      for (const worldName of target.isolatedWorlds.keys()) {
        target.isolatedWorlds.set(worldName, this.nextContextId++);
      }

      this.emitToTargetSubscribers(target.targetId, 'Page.frameStartedLoading', {
        frameId: target.frameId,
      });

      if (url === 'about:blank') {
        await target.page.setContent('<html><head></head><body></body></html>', 'about:blank');
      } else {
        await target.page.goto(url, { waitUntil: 'networkidle' });
      }

      await this.runInitScripts(target);

      target.history.push({
        id: this.nextHistorySeq++,
        url: target.page.url() || url,
        title: target.page.title(),
      });

      this.emitNavigationLifecycleEvents(target);

      return {
        frameId: target.frameId,
        loaderId,
      };
    }

    if (method === 'Page.reload') {
      const currentUrl = target.page.url();
      const loaderId = `loader-${this.nextLoaderSeq++}`;
      target.loaderId = loaderId;
      target.mainContextId = this.nextContextId++;
      for (const worldName of target.isolatedWorlds.keys()) {
        target.isolatedWorlds.set(worldName, this.nextContextId++);
      }

      this.emitToTargetSubscribers(target.targetId, 'Page.frameStartedLoading', {
        frameId: target.frameId,
      });

      if (currentUrl && currentUrl !== 'about:blank') {
        await target.page.goto(currentUrl, { waitUntil: 'networkidle' });
      }
      await this.runInitScripts(target);
      this.emitNavigationLifecycleEvents(target);
      return {};
    }

    if (method === 'Page.setContent' || method === 'Page.setDocumentContent') {
      const html = String(params.html ?? '');
      target.loaderId = `loader-${this.nextLoaderSeq++}`;
      target.mainContextId = this.nextContextId++;
      for (const worldName of target.isolatedWorlds.keys()) {
        target.isolatedWorlds.set(worldName, this.nextContextId++);
      }

      await target.page.setContent(html, target.page.url() || 'about:blank');
      await this.runInitScripts(target);
      this.emitNavigationLifecycleEvents(target);
      return {};
    }

    if (method === 'Page.getNavigationHistory') {
      return {
        currentIndex: Math.max(0, target.history.length - 1),
        entries: target.history.map((entry) => ({
          id: entry.id,
          url: entry.url,
          userTypedURL: entry.url,
          title: entry.title,
          transitionType: 'typed',
        })),
      };
    }

    if (method === 'Page.navigateToHistoryEntry') {
      const entryId = Number(params.entryId);
      const entry = target.history.find((h) => h.id === entryId);
      if (entry && entry.url && entry.url !== 'about:blank') {
        await target.page.goto(entry.url, { waitUntil: 'networkidle' });
        this.emitNavigationLifecycleEvents(target);
      }
      return {};
    }

    if (method === 'Page.getLayoutMetrics') {
      const vp = target.page.profile.viewport;
      const metrics = await target.page.evaluate<{ width: number; height: number; scrollHeight: number }>(
        `(() => {
          const w = Number(window.innerWidth) || ${vp.width};
          const h = Number(window.innerHeight) || ${vp.height};
          const sh = Math.max(h, Number(document.documentElement?.scrollHeight) || 0, Number(document.body?.scrollHeight) || 0);
          return { width: w, height: h, scrollHeight: sh };
        })()`,
      );
      const w = metrics?.width || vp.width;
      const h = metrics?.height || vp.height;
      const sh = metrics?.scrollHeight || h;
      const layoutViewport = { pageX: 0, pageY: 0, clientWidth: w, clientHeight: h };
      const visualViewport = { offsetX: 0, offsetY: 0, pageX: 0, pageY: 0, clientWidth: w, clientHeight: h, scale: 1, zoom: 1 };
      const contentSize = { x: 0, y: 0, width: w, height: sh };
      return {
        layoutViewport,
        visualViewport,
        contentSize,
        cssLayoutViewport: layoutViewport,
        cssVisualViewport: visualViewport,
        cssContentSize: contentSize,
      };
    }

    if (method === 'Page.close') {
      await this.closeTargetInternal(target.targetId);
      return {};
    }

    // ── Runtime domain ───────────────────────────────────────────────────────
    if (method === 'Runtime.enable') {
      target.runtimeEnabled = true;
      this.emitExecutionContexts(target, { client, sessionId });
      return {};
    }

    if (method === 'Runtime.disable') {
      target.runtimeEnabled = false;
      return {};
    }

    if (method === 'Runtime.evaluate') {
      const expression = String(params.expression ?? '');
      const returnByValue = Boolean(params.returnByValue);
      const awaitPromise = Boolean(params.awaitPromise);
      return await this.runtimeEvaluate(target, expression, returnByValue, awaitPromise);
    }

    if (method === 'Runtime.callFunctionOn') {
      const functionDeclaration = String(params.functionDeclaration ?? '');
      const objectId = typeof params.objectId === 'string' ? params.objectId : undefined;
      const args = Array.isArray(params.arguments)
        ? (params.arguments as Array<Record<string, unknown>>)
        : [];
      const returnByValue = Boolean(params.returnByValue);
      const awaitPromise = Boolean(params.awaitPromise);
      return await this.runtimeCallFunctionOn(
        target,
        functionDeclaration,
        objectId,
        args,
        returnByValue,
        awaitPromise,
      );
    }

    if (method === 'Runtime.getProperties') {
      const objectId = String(params.objectId ?? '');
      return await this.runtimeGetProperties(target, objectId);
    }

    if (method === 'Runtime.releaseObject') {
      const objectId = String(params.objectId ?? '');
      await target.page.evaluate(
        `(() => { if (globalThis.__aegisCdpObjects) delete globalThis.__aegisCdpObjects[${JSON.stringify(objectId)}]; })()`,
      );
      return {};
    }

    if (method === 'Runtime.releaseObjectGroup') {
      return {};
    }

    // ── DOM domain ───────────────────────────────────────────────────────────
    if (method === 'DOM.enable') {
      return {};
    }

    if (method === 'DOM.getDocument') {
      const url = target.page.url() || 'about:blank';
      return {
        root: {
          nodeId: 1,
          backendNodeId: 1,
          nodeType: 9,
          nodeName: '#document',
          localName: '',
          nodeValue: '',
          childNodeCount: 1,
          documentURL: url,
          baseURL: url,
          children: [
            {
              nodeId: 2,
              backendNodeId: 2,
              nodeType: 1,
              nodeName: 'HTML',
              localName: 'html',
              nodeValue: '',
              childNodeCount: 0,
              attributes: [],
            },
          ],
        },
      };
    }

    if (method === 'DOM.querySelector') {
      const nodeId = Number(params.nodeId ?? 1);
      const selector = String(params.selector ?? '');
      const resultNodeId = await target.page.evaluate<number>(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const root = globalThis.__aegisResolveNode(${nodeId}, 0, null) || document;
          if (!root || typeof root.querySelector !== 'function') return 0;
          const el = root.querySelector(${JSON.stringify(selector)});
          return el ? globalThis.__aegisGetNodeId(el) : 0;
        })()`,
      );
      return { nodeId: resultNodeId || 0 };
    }

    if (method === 'DOM.querySelectorAll') {
      const nodeId = Number(params.nodeId ?? 1);
      const selector = String(params.selector ?? '');
      const nodeIds = await target.page.evaluate<number[]>(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const root = globalThis.__aegisResolveNode(${nodeId}, 0, null) || document;
          if (!root || typeof root.querySelectorAll !== 'function') return [];
          return Array.from(root.querySelectorAll(${JSON.stringify(selector)})).map((el) => globalThis.__aegisGetNodeId(el));
        })()`,
      );
      return { nodeIds: Array.isArray(nodeIds) ? nodeIds : [] };
    }

    if (method === 'DOM.getOuterHTML') {
      const nodeId = typeof params.nodeId === 'number' ? params.nodeId : 0;
      const backendNodeId = typeof params.backendNodeId === 'number' ? params.backendNodeId : 0;
      const objectId = typeof params.objectId === 'string' ? params.objectId : null;
      if ((!nodeId && !backendNodeId && !objectId) || nodeId === 1) {
        return { outerHTML: target.page.content() };
      }
      const outerHTML = await target.page.evaluate<string>(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const node = globalThis.__aegisResolveNode(${nodeId}, ${backendNodeId}, ${JSON.stringify(objectId)});
          if (!node) return '';
          return node.outerHTML ?? node.documentElement?.outerHTML ?? '';
        })()`,
      );
      return { outerHTML: outerHTML || '' };
    }

    if (method === 'DOM.describeNode') {
      const nodeId = typeof params.nodeId === 'number' ? params.nodeId : 0;
      const backendNodeId = typeof params.backendNodeId === 'number' ? params.backendNodeId : 0;
      const objectId = typeof params.objectId === 'string' ? params.objectId : null;
      const described = await target.page.evaluate<Record<string, unknown> | null>(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const node = globalThis.__aegisResolveNode(${nodeId}, ${backendNodeId}, ${JSON.stringify(objectId)});
          if (!node) return null;
          return globalThis.__aegisDescribeNode(node, ${JSON.stringify(target.frameId)});
        })()`,
      );
      if (!described) {
        throw new Error('Could not find node with given id');
      }
      return { node: described };
    }

    if (method === 'DOM.resolveNode') {
      const nodeId = typeof params.nodeId === 'number' ? params.nodeId : 0;
      const backendNodeId = typeof params.backendNodeId === 'number' ? params.backendNodeId : 0;
      const oid = `obj-${this.nextObjectSeq++}`;
      const resolved = await target.page.evaluate<Record<string, unknown> | null>(
        `(() => {
          ${this.buildSerializerHelpersJs(oid)}
          const node = globalThis.__aegisResolveNode(${nodeId}, ${backendNodeId}, null);
          if (!node) return null;
          return __serialize(node, false);
        })()`,
      );
      if (!resolved) {
        throw new Error('No node with given id found');
      }
      return { object: resolved };
    }

    if (method === 'DOM.requestNode') {
      const objectId = typeof params.objectId === 'string' ? params.objectId : null;
      const resultNodeId = await target.page.evaluate<number>(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const node = globalThis.__aegisResolveNode(0, 0, ${JSON.stringify(objectId)});
          return node ? globalThis.__aegisGetNodeId(node) : 0;
        })()`,
      );
      return { nodeId: resultNodeId || 0 };
    }

    if (method === 'DOM.getContentQuads') {
      const nodeId = typeof params.nodeId === 'number' ? params.nodeId : 0;
      const backendNodeId = typeof params.backendNodeId === 'number' ? params.backendNodeId : 0;
      const objectId = typeof params.objectId === 'string' ? params.objectId : null;
      const quads = await target.page.evaluate<number[][]>(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const node = globalThis.__aegisResolveNode(${nodeId}, ${backendNodeId}, ${JSON.stringify(objectId)});
          if (!node || typeof node.getBoundingClientRect !== 'function') return [];
          const r = node.getBoundingClientRect();
          if (!r) return [];
          const x = Number(r.x ?? r.left ?? 0);
          const y = Number(r.y ?? r.top ?? 0);
          const w = Number(r.width ?? 0);
          const h = Number(r.height ?? 0);
          if (w <= 0 && h <= 0) return [];
          return [[x, y, x + w, y, x + w, y + h, x, y + h]];
        })()`,
      );
      return { quads: Array.isArray(quads) ? quads : [] };
    }

    if (method === 'DOM.getBoxModel') {
      const nodeId = typeof params.nodeId === 'number' ? params.nodeId : 0;
      const backendNodeId = typeof params.backendNodeId === 'number' ? params.backendNodeId : 0;
      const objectId = typeof params.objectId === 'string' ? params.objectId : null;
      const model = await target.page.evaluate<Record<string, unknown> | null>(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const node = globalThis.__aegisResolveNode(${nodeId}, ${backendNodeId}, ${JSON.stringify(objectId)});
          if (!node || typeof node.getBoundingClientRect !== 'function') return null;
          const r = node.getBoundingClientRect();
          const x = Number(r?.x ?? r?.left ?? 0);
          const y = Number(r?.y ?? r?.top ?? 0);
          const w = Number(r?.width ?? 0);
          const h = Number(r?.height ?? 0);
          const quad = [x, y, x + w, y, x + w, y + h, x, y + h];
          return { content: quad, padding: quad, border: quad, margin: quad, width: Math.round(w), height: Math.round(h) };
        })()`,
      );
      if (!model) {
        throw new Error('Could not compute box model.');
      }
      return { model };
    }

    if (method === 'DOM.scrollIntoViewIfNeeded') {
      const nodeId = typeof params.nodeId === 'number' ? params.nodeId : 0;
      const backendNodeId = typeof params.backendNodeId === 'number' ? params.backendNodeId : 0;
      const objectId = typeof params.objectId === 'string' ? params.objectId : null;
      await target.page.evaluate(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const node = globalThis.__aegisResolveNode(${nodeId}, ${backendNodeId}, ${JSON.stringify(objectId)});
          if (node && typeof node.scrollIntoView === 'function') {
            try { node.scrollIntoView(); } catch {}
          }
        })()`,
      );
      return {};
    }

    if (method === 'DOM.focus') {
      const nodeId = typeof params.nodeId === 'number' ? params.nodeId : 0;
      const backendNodeId = typeof params.backendNodeId === 'number' ? params.backendNodeId : 0;
      const objectId = typeof params.objectId === 'string' ? params.objectId : null;
      await target.page.evaluate(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const node = globalThis.__aegisResolveNode(${nodeId}, ${backendNodeId}, ${JSON.stringify(objectId)});
          if (node) {
            globalThis.__aegisSetActiveElement(node);
            if (typeof node.focus === 'function') {
              try { node.focus(); } catch {}
            }
          }
        })()`,
      );
      return {};
    }

    // ── Input domain ─────────────────────────────────────────────────────────
    if (method === 'Input.insertText') {
      const text = typeof params.text === 'string' ? params.text : '';
      await target.page.evaluate(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const el = (document && document.__aegisActiveElement) || document.activeElement;
          if (!el || el.nodeType !== 1) return;
          const tag = (el.tagName || '').toUpperCase();
          if (tag === 'INPUT' || tag === 'TEXTAREA') {
            const cur = String(el.value ?? '');
            const start = typeof el.__aegisSelStart === 'number' ? el.__aegisSelStart : (typeof el.selectionStart === 'number' ? el.selectionStart : cur.length);
            const end = typeof el.__aegisSelEnd === 'number' ? el.__aegisSelEnd : (typeof el.selectionEnd === 'number' ? el.selectionEnd : cur.length);
            const next = cur.slice(0, start) + ${JSON.stringify(text)} + cur.slice(end);
            el.value = next;
            if (typeof el.setAttribute === 'function' && tag === 'INPUT') {
              // Keep DOM attribute synchronized only if value property is shadowed cleanly
              if (el.value !== next) el.setAttribute('value', next);
            }
            const caret = start + ${JSON.stringify(text)}.length;
            el.__aegisSelStart = caret;
            el.__aegisSelEnd = caret;
            try { el.selectionStart = caret; el.selectionEnd = caret; } catch {}
            const InputEv = globalThis.InputEvent || Event;
            el.dispatchEvent(new InputEv('input', { bubbles: true, cancelable: true, data: ${JSON.stringify(text)} }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
          } else if (el.isContentEditable || el.getAttribute?.('contenteditable') === 'true') {
            el.textContent = (el.textContent || '') + ${JSON.stringify(text)};
            el.dispatchEvent(new Event('input', { bubbles: true }));
          }
        })()`,
      );
      return {};
    }

    if (method === 'Input.dispatchKeyEvent') {
      const type = String(params.type ?? '');
      const key = typeof params.key === 'string' ? params.key : '';
      const text = typeof params.text === 'string' ? params.text : '';
      const code = typeof params.code === 'string' ? params.code : '';
      await target.page.evaluate(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const el = (document && document.__aegisActiveElement) || document.activeElement || document.body;
          if (!el) return;
          const KeyEv = globalThis.KeyboardEvent || Event;
          const type = ${JSON.stringify(type)};
          const key = ${JSON.stringify(key)};
          const text = ${JSON.stringify(text)};
          const code = ${JSON.stringify(code)};
          const tag = (el.tagName || '').toUpperCase();
          if (type === 'keyDown' || type === 'rawKeyDown') {
            const ev = new KeyEv('keydown', { key, code, bubbles: true, cancelable: true });
            el.dispatchEvent(ev);
            if (!ev.defaultPrevented && key === 'Backspace' && (tag === 'INPUT' || tag === 'TEXTAREA')) {
              const cur = String(el.value ?? '');
              const start = typeof el.__aegisSelStart === 'number' ? el.__aegisSelStart : cur.length;
              const end = typeof el.__aegisSelEnd === 'number' ? el.__aegisSelEnd : cur.length;
              const next = start !== end ? cur.slice(0, start) + cur.slice(end) : cur.slice(0, Math.max(0, start - 1)) + cur.slice(start);
              const caret = start !== end ? start : Math.max(0, start - 1);
              el.value = next;
              el.__aegisSelStart = caret;
              el.__aegisSelEnd = caret;
              el.dispatchEvent(new Event('input', { bubbles: true }));
              el.dispatchEvent(new Event('change', { bubbles: true }));
            } else if (!ev.defaultPrevented && key === 'Enter') {
              if (tag === 'BUTTON') {
                el.dispatchEvent(new (globalThis.MouseEvent || Event)('click', { bubbles: true, cancelable: true }));
              } else if (tag === 'INPUT' && typeof el.closest === 'function') {
                const form = el.closest('form');
                if (form) form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
              }
            }
          } else if (type === 'char' && text && (tag === 'INPUT' || tag === 'TEXTAREA')) {
            const cur = String(el.value ?? '');
            const start = typeof el.__aegisSelStart === 'number' ? el.__aegisSelStart : cur.length;
            const end = typeof el.__aegisSelEnd === 'number' ? el.__aegisSelEnd : cur.length;
            el.value = cur.slice(0, start) + text + cur.slice(end);
            const caret = start + text.length;
            el.__aegisSelStart = caret;
            el.__aegisSelEnd = caret;
            el.dispatchEvent(new Event('input', { bubbles: true }));
          } else if (type === 'keyUp') {
            el.dispatchEvent(new KeyEv('keyup', { key, code, bubbles: true, cancelable: true }));
          }
        })()`,
      );
      return {};
    }

    if (method === 'Input.dispatchMouseEvent') {
      const type = String(params.type ?? '');
      const x = Number(params.x ?? 0);
      const y = Number(params.y ?? 0);
      const button = String(params.button ?? 'left');
      const clickCount = Number(params.clickCount ?? 1);
      await target.page.evaluate(
        `(() => {
          ${this.buildCdpDomHelpersJs()}
          const x = ${x};
          const y = ${y};
          const type = ${JSON.stringify(type)};
          const buttonName = ${JSON.stringify(button)};
          const buttonCode = buttonName === 'right' ? 2 : (buttonName === 'middle' ? 1 : 0);
          const init = { clientX: x, clientY: y, button: buttonCode, detail: ${clickCount}, bubbles: true, cancelable: true };
          const el = (typeof document.elementFromPoint === 'function' ? document.elementFromPoint(x, y) : null) || document.body;
          if (!el) return;
          const MouseEv = globalThis.MouseEvent || Event;
          const PointerEv = globalThis.PointerEvent || MouseEv;
          if (type === 'mouseMoved') {
            el.dispatchEvent(new PointerEv('pointermove', init));
            el.dispatchEvent(new MouseEv('mousemove', init));
          } else if (type === 'mousePressed') {
            globalThis.__aegisMouseDownTarget = el;
            el.dispatchEvent(new PointerEv('pointerdown', init));
            const md = new MouseEv('mousedown', init);
            el.dispatchEvent(md);
            if (!md.defaultPrevented) {
              globalThis.__aegisSetActiveElement(el);
            }
          } else if (type === 'mouseReleased') {
            el.dispatchEvent(new PointerEv('pointerup', init));
            el.dispatchEvent(new MouseEv('mouseup', init));
            if (buttonName === 'left' || buttonName === 'none' || !buttonName) {
              const downEl = globalThis.__aegisMouseDownTarget;
              globalThis.__aegisMouseDownTarget = null;
              if (!downEl || downEl === el || (el.contains && el.contains(downEl)) || (downEl.contains && downEl.contains(el))) {
                const tag = (el.tagName || '').toUpperCase();
                const inputType = (el.getAttribute?.('type') || '').toLowerCase();
                const clickEv = new MouseEv('click', init);
                el.dispatchEvent(clickEv);
                if (!clickEv.defaultPrevented) {
                  if (tag === 'INPUT' && inputType === 'checkbox') {
                    el.checked = !el.checked;
                    el.dispatchEvent(new Event('input', { bubbles: true }));
                    el.dispatchEvent(new Event('change', { bubbles: true }));
                  } else if (tag === 'INPUT' && inputType === 'radio') {
                    el.checked = true;
                    el.dispatchEvent(new Event('input', { bubbles: true }));
                    el.dispatchEvent(new Event('change', { bubbles: true }));
                  } else {
                    const submitBtn = (tag === 'BUTTON' && (!inputType || inputType === 'submit')) || (tag === 'INPUT' && inputType === 'submit')
                      ? el
                      : (typeof el.closest === 'function' ? el.closest('button[type="submit"], button:not([type]), input[type="submit"]') : null);
                    if (submitBtn) {
                      const form = submitBtn.form || (typeof submitBtn.closest === 'function' ? submitBtn.closest('form') : null);
                      if (form) {
                        form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
                      }
                    }
                  }
                }
              }
            }
          }
        })()`,
      );
      return {};
    }

    // ── Network domain ───────────────────────────────────────────────────────
    if (method === 'Network.enable') {
      target.networkEnabled = true;
      return {};
    }

    if (method === 'Network.disable') {
      target.networkEnabled = false;
      return {};
    }

    if (method === 'Network.setExtraHTTPHeaders') {
      const headers = params.headers as Record<string, string> | undefined;
      if (headers && typeof headers === 'object') {
        target.extraHeaders = { ...headers };
      }
      return {};
    }

    if (method === 'Network.setUserAgentOverride') {
      if (typeof params.userAgent === 'string') {
        target.userAgentOverride = params.userAgent;
      }
      return {};
    }

    if (method === 'Network.getCookies' || method === 'Storage.getCookies') {
      const telemetry = target.page.getTelemetry();
      const { domainAndRegistry } = safeOriginAndDomain(target.page.url() || 'http://localhost');
      const cookies = Object.entries(telemetry.cookies).map(([name, value]) => ({
        name,
        value,
        domain: domainAndRegistry || 'localhost',
        path: '/',
        expires: -1,
        size: name.length + value.length,
        httpOnly: false,
        secure: (target.page.url() || '').startsWith('https://'),
        session: true,
      }));
      return { cookies };
    }

    if (method === 'Network.clearBrowserCookies' || method === 'Storage.clearCookies') {
      try {
        await target.page.evaluate(
          `(() => {
            const parts = (document.cookie || '').split(';');
            for (const part of parts) {
              const eq = part.indexOf('=');
              const name = (eq > -1 ? part.slice(0, eq) : part).trim();
              if (name) document.cookie = name + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
            }
          })()`,
        );
      } catch {
        // ignore on blank documents
      }
      return {};
    }

    // ── Fallback for optional Playwright domains ─────────────────────────────
    const domain = method.split('.')[0];
    if (BENIGN_NOOP_DOMAINS.has(domain)) {
      return {};
    }

    // Unknown method: return empty object for smooth CDP compatibility rather than crashing handshake
    return {};
  }

  private buildCdpDomHelpersJs(): string {
    return `
      if (!globalThis.__aegisCdpShimsInstalled) {
        globalThis.__aegisCdpShimsInstalled = true;
        if (typeof globalThis.XMLSerializer === 'undefined') {
          globalThis.XMLSerializer = class XMLSerializer {
            serializeToString(node) {
              if (!node) return '';
              if (node.nodeType === 10) return '<!DOCTYPE ' + (node.name || 'html') + '>';
              if (node.nodeType === 8) return '<!--' + (node.nodeValue || '') + '-->';
              if (node.nodeType === 3) return String(node.nodeValue || '');
              if (typeof node.outerHTML === 'string') return node.outerHTML;
              if (node.documentElement && typeof node.documentElement.outerHTML === 'string') return node.documentElement.outerHTML;
              return String(node.toString ? node.toString() : '');
            }
          };
        }
        const BaseEvent = globalThis.Event;
        if (BaseEvent) {
          for (const evName of ['MouseEvent', 'PointerEvent', 'KeyboardEvent', 'InputEvent', 'FocusEvent']) {
            if (typeof globalThis[evName] === 'undefined') {
              globalThis[evName] = class extends BaseEvent {
                constructor(type, init = {}) {
                  super(type, init);
                  if (init && typeof init === 'object') {
                    for (const [k, v] of Object.entries(init)) {
                      if (!(k in this)) {
                        try { this[k] = v; } catch {}
                      }
                    }
                  }
                }
              };
            }
          }
        }
        const ElProto = globalThis.Element && globalThis.Element.prototype;
        if (ElProto && typeof ElProto.checkVisibility !== 'function') {
          ElProto.checkVisibility = function() {
            let cur = this;
            while (cur && cur.nodeType === 1) {
              if (cur.hasAttribute && cur.hasAttribute('hidden')) return false;
              const styleAttr = cur.getAttribute ? (cur.getAttribute('style') || '') : '';
              if (/display\\s*:\\s*none/i.test(styleAttr)) return false;
              if (/visibility\\s*:\\s*hidden/i.test(styleAttr)) return false;
              cur = cur.parentElement;
            }
            return true;
          };
        }
        if (ElProto && typeof ElProto.scrollIntoViewIfNeeded !== 'function') {
          ElProto.scrollIntoViewIfNeeded = function() {
            if (typeof this.scrollIntoView === 'function') {
              try { this.scrollIntoView(); } catch {}
            }
          };
        }
        const __setActiveOnDoc = function(next) {
          const doc = (next && (next.nodeType === 9 ? next : next.ownerDocument)) || (typeof document !== 'undefined' ? document : null);
          if (!doc) return;
          const prev = doc.__aegisActiveElement || null;
          if (prev === next) return;
          doc.__aegisActiveElement = next || null;
          const view = doc.defaultView;
          const Ev = (view && (view.FocusEvent || view.Event)) || (typeof Event !== 'undefined' ? Event : null);
          if (prev && typeof prev.dispatchEvent === 'function' && Ev) {
            try { prev.dispatchEvent(new Ev('blur', { bubbles: false })); } catch {}
            try { prev.dispatchEvent(new Ev('focusout', { bubbles: true })); } catch {}
          }
          if (next && typeof next.dispatchEvent === 'function' && Ev) {
            try { next.dispatchEvent(new Ev('focus', { bubbles: false })); } catch {}
            try { next.dispatchEvent(new Ev('focusin', { bubbles: true })); } catch {}
          }
        };
        globalThis.__aegisSetActiveElement = __setActiveOnDoc;
        const HtmlElProto = globalThis.HTMLElement && globalThis.HTMLElement.prototype;
        if (HtmlElProto && !HtmlElProto.__aegisFocusWrappedV2) {
          const origFocus = HtmlElProto.__aegisOrigFocus || HtmlElProto.focus;
          const origBlur = HtmlElProto.__aegisOrigBlur || HtmlElProto.blur;
          HtmlElProto.__aegisOrigFocus = origFocus;
          HtmlElProto.__aegisOrigBlur = origBlur;
          HtmlElProto.focus = function() {
            const doc = this && this.ownerDocument;
            if (doc) {
              const prev = doc.__aegisActiveElement || null;
              if (prev !== this) {
                doc.__aegisActiveElement = this;
                const view = doc.defaultView;
                const Ev = (view && (view.FocusEvent || view.Event)) || null;
                if (prev && typeof prev.dispatchEvent === 'function' && Ev) {
                  try { prev.dispatchEvent(new Ev('blur', { bubbles: false })); } catch {}
                  try { prev.dispatchEvent(new Ev('focusout', { bubbles: true })); } catch {}
                }
                if (typeof this.dispatchEvent === 'function' && Ev) {
                  try { this.dispatchEvent(new Ev('focus', { bubbles: false })); } catch {}
                  try { this.dispatchEvent(new Ev('focusin', { bubbles: true })); } catch {}
                }
              }
            }
            if (typeof origFocus === 'function') {
              try { return origFocus.apply(this, arguments); } catch {}
            }
          };
          HtmlElProto.blur = function() {
            const doc = this && this.ownerDocument;
            if (doc && doc.__aegisActiveElement === this) {
              doc.__aegisActiveElement = doc.body || null;
              const view = doc.defaultView;
              const Ev = (view && (view.FocusEvent || view.Event)) || null;
              if (typeof this.dispatchEvent === 'function' && Ev) {
                try { this.dispatchEvent(new Ev('blur', { bubbles: false })); } catch {}
                try { this.dispatchEvent(new Ev('focusout', { bubbles: true })); } catch {}
              }
            }
            if (typeof origBlur === 'function') {
              try { return origBlur.apply(this, arguments); } catch {}
            }
          };
          HtmlElProto.__aegisFocusWrappedV2 = true;
        }
        for (const ctorName of ['HTMLInputElement', 'HTMLTextAreaElement']) {
          const proto = globalThis[ctorName] && globalThis[ctorName].prototype;
          if (proto && typeof proto.setSelectionRange !== 'function') {
            proto.setSelectionRange = function(start, end) {
              const len = String(this.value ?? '').length;
              this.__aegisSelStart = Math.max(0, Math.min(len, Number(start) || 0));
              this.__aegisSelEnd = Math.max(this.__aegisSelStart, Math.min(len, Number(end) || 0));
            };
          }
          if (proto && typeof proto.select !== 'function') {
            proto.select = function() {
              const len = String(this.value ?? '').length;
              this.__aegisSelStart = 0;
              this.__aegisSelEnd = len;
              if (typeof this.focus === 'function') this.focus();
            };
          }
        }
        try {
          if (document && !Object.getOwnPropertyDescriptor(document, 'activeElement')) {
            Object.defineProperty(document, 'activeElement', {
              configurable: true,
              get() {
                return this.__aegisActiveElement || this.body || this.documentElement || null;
              },
            });
          }
        } catch {}
        if (document && typeof document.elementsFromPoint !== 'function') {
          document.elementsFromPoint = function(x, y) {
            const hits = [];
            const all = document.querySelectorAll ? Array.from(document.querySelectorAll('*')) : [];
            for (let i = all.length - 1; i >= 0; i--) {
              const el = all[i];
              if (!el || typeof el.getBoundingClientRect !== 'function') continue;
              if (typeof el.checkVisibility === 'function' && !el.checkVisibility()) continue;
              const r = el.getBoundingClientRect();
              if (!r || (r.width <= 0 && r.height <= 0)) continue;
              if (x >= r.left && x <= r.right && y >= r.top && y <= r.bottom) {
                hits.push(el);
              }
            }
            if (document.body && !hits.includes(document.body)) hits.push(document.body);
            if (document.documentElement && !hits.includes(document.documentElement)) hits.push(document.documentElement);
            return hits;
          };
        }
        if (document && typeof document.elementFromPoint !== 'function') {
          document.elementFromPoint = function(x, y) {
            const hits = document.elementsFromPoint(x, y);
            return hits.length > 0 ? hits[0] : null;
          };
        }
        const nodes = (globalThis.__aegisCdpNodes = globalThis.__aegisCdpNodes || { nextId: 3, map: Object.create(null), weak: new WeakMap() });
        globalThis.__aegisGetNodeId = function(node) {
          if (!node) return 0;
          if (node === document) return 1;
          if (node === document.documentElement) return 2;
          if (typeof node === 'object') {
            const existing = nodes.weak.get(node);
            if (existing) return existing;
            const id = nodes.nextId++;
            nodes.map[id] = node;
            nodes.weak.set(node, id);
            return id;
          }
          return 0;
        };
        globalThis.__aegisResolveNode = function(nodeId, backendNodeId, objectId) {
          if (objectId && globalThis.__aegisCdpObjects) {
            return globalThis.__aegisCdpObjects[objectId] || null;
          }
          const id = nodeId || backendNodeId || 0;
          if (!id) return null;
          if (id === 1) return document;
          if (id === 2) return document.documentElement;
          return nodes.map[id] || null;
        };
        globalThis.__aegisDescribeNode = function(node, frameId) {
          const id = globalThis.__aegisGetNodeId(node);
          const nodeType = typeof node.nodeType === 'number' ? node.nodeType : 1;
          const nodeName = node.nodeName || (nodeType === 9 ? '#document' : (node.tagName || 'DIV'));
          const localName = nodeType === 1 ? String(node.localName || node.tagName || '').toLowerCase() : '';
          const out = {
            nodeId: id,
            backendNodeId: id,
            nodeType,
            nodeName,
            localName,
            nodeValue: node.nodeValue ?? '',
            childNodeCount: node.childNodes ? node.childNodes.length : 0,
          };
          if (nodeType === 1 && node.attributes) {
            const attrs = [];
            for (const attr of Array.from(node.attributes)) {
              attrs.push(String(attr.name ?? ''), String(attr.value ?? ''));
            }
            out.attributes = attrs;
          }
          if (nodeType === 9 || localName === 'iframe' || localName === 'frame') {
            out.frameId = frameId;
          }
          if (nodeType === 9) {
            const u = String(document.URL || location?.href || 'about:blank');
            out.documentURL = u;
            out.baseURL = u;
          }
          return out;
        };
      }
    `;
  }

  private buildSerializerHelpersJs(objectIdPrefix: string): string {
    return `
      ${this.buildCdpDomHelpersJs()}
      const __store = (globalThis.__aegisCdpObjects = globalThis.__aegisCdpObjects || Object.create(null));
      const __serialize = (val, byValue) => {
        if (val === undefined) return { type: 'undefined' };
        if (val === null) return { type: 'object', subtype: 'null', value: null };
        const t = typeof val;
        if (t === 'boolean') return { type: 'boolean', value: val };
        if (t === 'string') return { type: 'string', value: val };
        if (t === 'number') {
          if (Number.isNaN(val)) return { type: 'number', unserializableValue: 'NaN', description: 'NaN' };
          if (val === Infinity) return { type: 'number', unserializableValue: 'Infinity', description: 'Infinity' };
          if (val === -Infinity) return { type: 'number', unserializableValue: '-Infinity', description: '-Infinity' };
          if (Object.is(val, -0)) return { type: 'number', unserializableValue: '-0', description: '-0' };
          return { type: 'number', value: val, description: String(val) };
        }
        if (t === 'bigint') return { type: 'bigint', unserializableValue: String(val) + 'n', description: String(val) + 'n' };
        if (byValue) {
          try {
            return { type: t === 'function' ? 'function' : 'object', value: JSON.parse(JSON.stringify(val)) };
          } catch {
            return { type: t === 'function' ? 'function' : 'object', value: String(val) };
          }
        }
        const oid = ${JSON.stringify(objectIdPrefix)};
        __store[oid] = val;
        if (t === 'function') {
          return { type: 'function', className: 'Function', description: Function.prototype.toString.call(val).slice(0, 120), objectId: oid };
        }
        const isArr = Array.isArray(val);
        const className = (val && val.constructor && val.constructor.name) ? val.constructor.name : 'Object';
        const out = { type: 'object', className, description: className, objectId: oid };
        if (isArr) out.subtype = 'array';
        else if (val instanceof Error) out.subtype = 'error';
        else if (val instanceof RegExp) out.subtype = 'regexp';
        else if (val instanceof Date) out.subtype = 'date';
        else if (val && typeof val.nodeType === 'number') out.subtype = 'node';
        return out;
      };
      const __makeException = (err) => {
        const text = (err && err.message) ? String(err.message) : String(err);
        const desc = (err && err.stack) ? String(err.stack) : text;
        return {
          result: { type: 'object', subtype: 'error', className: (err && err.name) || 'Error', description: desc },
          exceptionDetails: {
            exceptionId: 1,
            text: 'Uncaught ' + text,
            lineNumber: 0,
            columnNumber: 0,
            exception: { type: 'object', subtype: 'error', className: (err && err.name) || 'Error', description: desc }
          }
        };
      };
    `;
  }

  private async runtimeEvaluate(
    target: TargetState,
    expression: string,
    returnByValue: boolean,
    awaitPromise: boolean,
  ): Promise<Record<string, unknown>> {
    const oid = `obj-${this.nextObjectSeq++}`;
    const helpers = this.buildSerializerHelpersJs(oid);
    const cleaned = expression
      .replace(/\/\/[#@]\s*source(?:Mapping)?URL=[^\r\n]*/g, '')
      .trim()
      .replace(/;+\s*$/, '');

    const wrappedExpression = `(() => {
      ${helpers}
      try {
        const __val = (
${cleaned || 'undefined'}
        );
        if (${awaitPromise ? 'true' : 'false'} && __val && (typeof __val === 'object' || typeof __val === 'function') && typeof __val.then === 'function') {
          return __val.then(
            (resolved) => ({ result: __serialize(resolved, ${returnByValue ? 'true' : 'false'}) }),
            (err) => __makeException(err)
          );
        }
        return { result: __serialize(__val, ${returnByValue ? 'true' : 'false'}) };
      } catch (err) {
        return __makeException(err);
      }
    })()`;

    try {
      const payload = await target.page.evaluate<Record<string, unknown>>(wrappedExpression);
      if (payload && typeof payload === 'object' && 'result' in payload) {
        return payload;
      }
      return { result: { type: 'undefined' } };
    } catch (err) {
      // Fallback for multi-statement scripts that cannot be parenthesized as an expression
      const msg = err instanceof Error ? err.message : String(err);
      if (/SyntaxError|Unexpected/i.test(msg)) {
        try {
          const indirectEvalScript = `(() => {
            ${helpers}
            try {
              const __val = (0, eval)(${JSON.stringify(expression)});
              if (${awaitPromise ? 'true' : 'false'} && __val && (typeof __val === 'object' || typeof __val === 'function') && typeof __val.then === 'function') {
                return __val.then(
                  (resolved) => ({ result: __serialize(resolved, ${returnByValue ? 'true' : 'false'}) }),
                  (err) => __makeException(err)
                );
              }
              return { result: __serialize(__val, ${returnByValue ? 'true' : 'false'}) };
            } catch (e) {
              return __makeException(e);
            }
          })()`;
          const payload = await target.page.evaluate<Record<string, unknown>>(indirectEvalScript);
          if (payload && typeof payload === 'object' && 'result' in payload) {
            return payload;
          }
          return { result: { type: 'undefined' } };
        } catch (fallbackErr) {
          return this.makeHostException(fallbackErr);
        }
      }
      return this.makeHostException(err);
    }
  }

  private async runtimeCallFunctionOn(
    target: TargetState,
    functionDeclaration: string,
    objectId: string | undefined,
    args: Array<Record<string, unknown>>,
    returnByValue: boolean,
    awaitPromise: boolean,
  ): Promise<Record<string, unknown>> {
    const oid = `obj-${this.nextObjectSeq++}`;
    const helpers = this.buildSerializerHelpersJs(oid);
    const serializedArgsSpec = JSON.stringify(args);
    const cleanedFn = functionDeclaration
      .replace(/\/\/[#@]\s*source(?:Mapping)?URL=[^\r\n]*/g, '')
      .trim()
      .replace(/;+\s*$/, '');

    const script = `(() => {
      ${helpers}
      try {
        const __thisObj = ${objectId ? `__store[${JSON.stringify(objectId)}]` : 'globalThis'};
        const __argSpecs = ${serializedArgsSpec};
        const __resolvedArgs = __argSpecs.map((spec) => {
          if (spec && typeof spec.objectId === 'string') {
            return __store[spec.objectId];
          }
          if (spec && typeof spec.unserializableValue === 'string') {
            if (spec.unserializableValue === 'NaN') return NaN;
            if (spec.unserializableValue === 'Infinity') return Infinity;
            if (spec.unserializableValue === '-Infinity') return -Infinity;
            if (spec.unserializableValue === '-0') return -0;
            if (spec.unserializableValue === 'undefined') return undefined;
            if (spec.unserializableValue.endsWith('n')) return BigInt(spec.unserializableValue.slice(0, -1));
          }
          return spec ? spec.value : undefined;
        });
        const __fn = (
${cleanedFn}
        );
        const __val = __fn.apply(__thisObj, __resolvedArgs);
        if (${awaitPromise ? 'true' : 'false'} && __val && (typeof __val === 'object' || typeof __val === 'function') && typeof __val.then === 'function') {
          return __val.then(
            (resolved) => ({ result: __serialize(resolved, ${returnByValue ? 'true' : 'false'}) }),
            (err) => __makeException(err)
          );
        }
        return { result: __serialize(__val, ${returnByValue ? 'true' : 'false'}) };
      } catch (err) {
        return __makeException(err);
      }
    })()`;

    try {
      const payload = await target.page.evaluate<Record<string, unknown>>(script);
      if (payload && typeof payload === 'object' && 'result' in payload) {
        return payload;
      }
      return { result: { type: 'undefined' } };
    } catch (err) {
      return this.makeHostException(err);
    }
  }

  private async runtimeGetProperties(
    target: TargetState,
    objectId: string,
  ): Promise<Record<string, unknown>> {
    const prefix = `prop-${this.nextObjectSeq++}-`;
    const script = `(() => {
      const __store = (globalThis.__aegisCdpObjects = globalThis.__aegisCdpObjects || Object.create(null));
      const obj = __store[${JSON.stringify(objectId)}];
      if (!obj || (typeof obj !== 'object' && typeof obj !== 'function')) {
        return { result: [] };
      }
      let idx = 0;
      const props = [];
      for (const name of Object.getOwnPropertyNames(obj)) {
        let val;
        try {
          val = obj[name];
        } catch {
          continue;
        }
        let remote;
        if (val === undefined) remote = { type: 'undefined' };
        else if (val === null) remote = { type: 'object', subtype: 'null', value: null };
        else if (typeof val === 'object' || typeof val === 'function') {
          const childOid = ${JSON.stringify(prefix)} + (idx++);
          __store[childOid] = val;
          remote = { type: typeof val, className: val.constructor?.name || 'Object', objectId: childOid };
        } else {
          remote = { type: typeof val, value: val };
        }
        props.push({
          name,
          value: remote,
          writable: true,
          configurable: true,
          enumerable: true,
          isOwn: true,
        });
      }
      return { result: props };
    })()`;

    const payload = await target.page.evaluate<Record<string, unknown>>(script);
    return payload && typeof payload === 'object' ? payload : { result: [] };
  }

  private makeHostException(err: unknown): Record<string, unknown> {
    const text = err instanceof Error ? err.message : String(err);
    const desc = err instanceof Error && err.stack ? err.stack : text;
    return {
      result: {
        type: 'object',
        subtype: 'error',
        className: err instanceof Error ? err.name : 'Error',
        description: desc,
      },
      exceptionDetails: {
        exceptionId: 1,
        text: `Uncaught ${text}`,
        lineNumber: 0,
        columnNumber: 0,
        exception: {
          type: 'object',
          subtype: 'error',
          className: err instanceof Error ? err.name : 'Error',
          description: desc,
        },
      },
    };
  }
}
