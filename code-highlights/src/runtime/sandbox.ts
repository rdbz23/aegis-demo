import vm from 'node:vm';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import type http from 'node:http';
import net from 'node:net';
import NodeWebSocket from 'ws';
import type { AegisDocument } from '../dom/document.js';
import type { AegisNetworkClient } from '../network/client.js';
import { isPrivateIp, SsrfBlockedError } from '../network/ssrf.js';
import type {
  BrowserProfile,
  EvasionProbeRecord,
  NetworkRequestRecord,
  ScriptExecutionRecord,
} from '../types.js';

let cachedBootstrapScript: vm.Script | null = null;

const FORBIDDEN_REQUEST_HEADERS = new Set([
  'host',
  'cookie',
  'origin',
  'referer',
  'content-length',
  'connection',
  'transfer-encoding',
]);

function stripForbiddenRequestHeaders(headers: Record<string, string>): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (FORBIDDEN_REQUEST_HEADERS.has(lower) || lower.startsWith('proxy-') || lower.startsWith('sec-')) {
      continue;
    }
    clean[k] = v;
  }
  return clean;
}

function redactHostPaths(msg: string): string {
  return msg
    .replace(/file:\/\/\/[^\s'")\]]+/gi, '[redacted]')
    .replace(/[A-Za-z]:\\[^\s'")\]]+/g, '[redacted]')
    .replace(/(?<![:\w])\/(?:Users|home|root|var|tmp|opt|etc|srv|private|Volumes|mnt|proc|sys)\/[^\s'")\]]+/g, '[redacted]')
    .replace(/\b[\w.-]+\.(?:ts|mts|cts|mjs|cjs)\b(?::\d+(?::\d+)?)?/g, '[redacted]');
}

async function resolvePinnedPublicIp(host: string): Promise<{ address: string; family: 4 | 6 }> {
  const clean = host.trim().replace(/^\[|\]$/g, '');
  if (!clean) throw new SsrfBlockedError('Blocked empty host');

  const ipVersion = net.isIP(clean);
  if (ipVersion !== 0) {
    if (isPrivateIp(clean)) throw new SsrfBlockedError(`Blocked private IP target: ${clean}`);
    return { address: clean, family: ipVersion === 6 ? 6 : 4 };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(clean, { all: true });
  } catch {
    throw new SsrfBlockedError(`Blocked unresolvable host: ${clean}`);
  }
  if (records.length === 0) {
    throw new SsrfBlockedError(`Blocked host with no DNS records: ${clean}`);
  }
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new SsrfBlockedError(`Blocked host ${clean} resolving to private IP ${rec.address}`);
    }
  }
  const first = records[0];
  return { address: first.address, family: first.family === 6 ? 6 : 4 };
}

interface HostMembrane {
  wrap<T>(val: T): T;
  unwrap<T>(val: T): T;
}

/**
 * WeakMap-cached Proxy membrane isolating host-realm objects/functions injected into node:vm
 * so prototype/constructor traversal always terminates in the VM realm's Object/Function.
 */
function createHostMembrane(
  context: vm.Context,
  protectedPrototypes: ReadonlySet<object>,
): HostMembrane {
  const intrinsics = vm.runInContext(
    '({ globalThis, Object, Function, ObjectProto: Object.prototype, FunctionProto: Function.prototype, ArrayProto: Array.prototype, Error, TypeError, RangeError, SyntaxError, URIError })',
    context,
  ) as {
    globalThis: object;
    Object: Function;
    Function: Function;
    ObjectProto: object;
    FunctionProto: object;
    ArrayProto: object;
    Error: ErrorConstructor;
    TypeError: TypeErrorConstructor;
    RangeError: RangeErrorConstructor;
    SyntaxError: SyntaxErrorConstructor;
    URIError: URIErrorConstructor;
  };

  const getVmFunction = (): Function => (context as any).Function ?? intrinsics.Function;
  const rawToProxy = new WeakMap<object, object>();
  const proxyToRaw = new WeakMap<object, object>();
  const vmFnToTrampoline = new WeakMap<Function, Function>();
  const trampolineToVmFn = new WeakMap<Function, Function>();

  const isProtectedHostTarget = (target: object): boolean =>
    protectedPrototypes.has(target) || (typeof target === 'function' && target instanceof Function);

  function isVmRealm(val: object): boolean {
    if (
      val === intrinsics.globalThis ||
      val === intrinsics.ObjectProto ||
      val === intrinsics.FunctionProto ||
      val === intrinsics.ArrayProto
    ) {
      return true;
    }
    let proto = Reflect.getPrototypeOf(val);
    while (proto !== null) {
      if (proto === intrinsics.ObjectProto || proto === intrinsics.FunctionProto) return true;
      proto = Reflect.getPrototypeOf(proto);
    }
    return false;
  }

  /** Convert any host exception into a sanitized VM-realm Error with host paths/stacks stripped. */
  function toVmError(err: unknown): unknown {
    if (err !== null && typeof err === 'object' && isVmRealm(err as object)) {
      return err;
    }
    const name = err instanceof Error ? err.name : 'Error';
    const rawMsg = err instanceof Error ? err.message : String(err);
    const safeMsg = redactHostPaths(rawMsg);
    const Ctor =
      name === 'TypeError'
        ? intrinsics.TypeError
        : name === 'RangeError'
          ? intrinsics.RangeError
          : name === 'SyntaxError'
            ? intrinsics.SyntaxError
            : name === 'URIError'
              ? intrinsics.URIError
              : intrinsics.Error;
    const vmErr = new Ctor(safeMsg);
    vmErr.stack = `${vmErr.name}: ${safeMsg}`;
    return vmErr;
  }

  function unwrap<T>(val: T): T {
    if (val === null || (typeof val !== 'object' && typeof val !== 'function')) return val;
    const raw = proxyToRaw.get(val as unknown as object);
    if (raw !== undefined) return raw as T;
    // Trampoline any non-host function (including null-prototype VM callbacks) so host args stay isolated
    if (typeof val === 'function') {
      const fn = val as unknown as Function;
      if (!proxyToRaw.has(fn) && !trampolineToVmFn.has(fn) && !(fn instanceof Function)) {
        let trampoline = vmFnToTrampoline.get(fn);
        if (!trampoline) {
          trampoline = function (this: unknown, ...args: unknown[]) {
            return unwrap(Reflect.apply(fn, wrap(this), args.map(wrap)));
          };
          vmFnToTrampoline.set(fn, trampoline);
          trampolineToVmFn.set(trampoline, fn);
        }
        return trampoline as unknown as T;
      }
    }
    return val;
  }

  function wrap<T>(val: T): T {
    if (val === null || (typeof val !== 'object' && typeof val !== 'function')) return val;
    const obj = val as unknown as object;

    if (typeof val === 'function') {
      const origVmFn = trampolineToVmFn.get(val as unknown as Function);
      if (origVmFn !== undefined) return origVmFn as unknown as T;
    }

    if (proxyToRaw.has(obj) || isVmRealm(obj)) return val;
    if (obj === Function) return getVmFunction() as unknown as T;
    if (obj === Object) return intrinsics.Object as unknown as T;

    const cached = rawToProxy.get(obj);
    if (cached !== undefined) return cached as T;

    const isFn = typeof obj === 'function';
    // Shadow target avoids Proxy invariant errors on non-configurable host properties
    const shadow: object = isFn
      ? Object.prototype.hasOwnProperty.call(obj, 'prototype')
        ? function () {}
        : () => {}
      : Array.isArray(obj)
        ? []
        : Object.create(null);

    const resolveProto = (): object | null => {
      if (isFn) return intrinsics.FunctionProto;
      const proto = Reflect.getPrototypeOf(obj);
      if (proto === null) return null;
      if (proto === Object.prototype) return intrinsics.ObjectProto;
      if (proto === Function.prototype) return intrinsics.FunctionProto;
      if (proto === Array.prototype) return intrinsics.ArrayProto;
      return wrap(proto);
    };

    let hasInstanceFn: Function | null = null;

    const proxy = new Proxy(shadow, {
      get(_shadow, prop) {
        if (prop === '__proto__') return resolveProto();
        if (prop === 'constructor') {
          if (isFn) return getVmFunction();
          try {
            return wrap(Reflect.get(obj, 'constructor', obj));
          } catch (err) {
            throw toVmError(err);
          }
        }
        if (isFn && prop === Symbol.hasInstance) {
          if (!hasInstanceFn) {
            hasInstanceFn = wrap((instance: unknown) => {
              const rawInst = unwrap(instance);
              return rawInst !== null && (typeof rawInst === 'object' || typeof rawInst === 'function')
                ? Function.prototype[Symbol.hasInstance].call(obj, rawInst)
                : false;
            });
          }
          return hasInstanceFn;
        }
        try {
          return wrap(Reflect.get(obj, prop, obj));
        } catch (err) {
          throw toVmError(err);
        }
      },
      set(_shadow, prop, value) {
        if (isProtectedHostTarget(obj)) return false;
        try {
          return Reflect.set(obj, prop, unwrap(value), obj);
        } catch (err) {
          throw toVmError(err);
        }
      },
      has(_shadow, prop) {
        try {
          return Reflect.has(obj, prop);
        } catch (err) {
          throw toVmError(err);
        }
      },
      deleteProperty(_shadow, prop) {
        if (isProtectedHostTarget(obj)) return false;
        try {
          return Reflect.deleteProperty(obj, prop);
        } catch (err) {
          throw toVmError(err);
        }
      },
      ownKeys() {
        try {
          return Reflect.ownKeys(obj);
        } catch (err) {
          throw toVmError(err);
        }
      },
      getOwnPropertyDescriptor(shadowTarget, prop) {
        try {
          const desc = Reflect.getOwnPropertyDescriptor(obj, prop);
          if (!desc) return undefined;
          const shadowDesc = Reflect.getOwnPropertyDescriptor(shadowTarget, prop);
          const wrappedDesc: PropertyDescriptor = {
            enumerable: desc.enumerable,
            configurable: shadowDesc ? shadowDesc.configurable : true,
          };
          if ('value' in desc) {
            wrappedDesc.value = wrap(desc.value);
            wrappedDesc.writable = desc.writable;
          } else {
            if (desc.get) wrappedDesc.get = wrap(desc.get) as () => any;
            if (desc.set) wrappedDesc.set = wrap(desc.set) as (v: any) => void;
          }
          return wrappedDesc;
        } catch (err) {
          throw toVmError(err);
        }
      },
      defineProperty(_shadow, prop, desc) {
        if (isProtectedHostTarget(obj)) return false;
        try {
          const unwrappedDesc: PropertyDescriptor = { ...desc };
          if ('value' in unwrappedDesc) unwrappedDesc.value = unwrap(unwrappedDesc.value);
          if (unwrappedDesc.get) unwrappedDesc.get = unwrap(unwrappedDesc.get);
          if (unwrappedDesc.set) unwrappedDesc.set = unwrap(unwrappedDesc.set);
          return Reflect.defineProperty(obj, prop, unwrappedDesc);
        } catch (err) {
          throw toVmError(err);
        }
      },
      getPrototypeOf() {
        try {
          return resolveProto();
        } catch (err) {
          throw toVmError(err);
        }
      },
      apply(_shadow, thisArg, args) {
        try {
          return wrap(Reflect.apply(obj as Function, unwrap(thisArg), args.map(unwrap)));
        } catch (err) {
          throw toVmError(err);
        }
      },
      construct(_shadow, args) {
        try {
          return wrap(Reflect.construct(obj as Function, args.map(unwrap)));
        } catch (err) {
          throw toVmError(err);
        }
      },
    });

    rawToProxy.set(obj, proxy);
    proxyToRaw.set(proxy, obj);
    return proxy as T;
  }

  return { wrap, unwrap };
}

export interface SandboxTelemetrySink {
  scripts: ScriptExecutionRecord[];
  evasionProbes: EvasionProbeRecord[];
  consoleLogs: Array<{ level: string; args: string[]; timestamp: number }>;
  errors: string[];
  localStorage: Record<string, string>;
}

export interface AegisV8SandboxOptions {
  profile: BrowserProfile;
  aegisDoc: AegisDocument;
  network: AegisNetworkClient;
  telemetry: SandboxTelemetrySink;
  scriptTimeoutMs?: number;
  initialUrl: string;
  onNavigate?: (url: string, reason: 'location.href' | 'location.assign' | 'location.replace') => void;
}

class MemoryStorage {
  private readonly store = new Map<string, string>();
  private readonly mirror?: Record<string, string>;

  constructor(mirror?: Record<string, string>) {
    this.mirror = mirror;
    if (mirror) {
      for (const [k, v] of Object.entries(mirror)) {
        this.store.set(k, v);
      }
    }
  }

  get length(): number {
    return this.store.size;
  }

  key(index: number): string | null {
    const keys = Array.from(this.store.keys());
    return index >= 0 && index < keys.length ? keys[index] : null;
  }

  getItem(key: string): string | null {
    const k = String(key);
    return this.store.has(k) ? this.store.get(k)! : null;
  }

  setItem(key: string, value: string): void {
    const k = String(key);
    const v = String(value);
    this.store.set(k, v);
    if (this.mirror) this.mirror[k] = v;
  }

  removeItem(key: string): void {
    const k = String(key);
    this.store.delete(k);
    if (this.mirror) delete this.mirror[k];
  }

  clear(): void {
    this.store.clear();
    if (this.mirror) {
      for (const k of Object.keys(this.mirror)) {
        delete this.mirror[k];
      }
    }
  }
}

interface PendingTimer {
  id: number;
  handle: ReturnType<typeof setTimeout>;
  delayMs: number;
  isInterval: boolean;
  done: boolean;
}

let canvasPatched = false;
const CANVAS_PROFILE_BY_DOC = new WeakMap<object, BrowserProfile>();

function patchCanvasOnce(sampleDoc: any): void {
  if (canvasPatched) return;
  canvasPatched = true;

  const canvas = sampleDoc.createElement?.('canvas');
  if (!canvas) return;
  const proto = Object.getPrototypeOf(canvas);
  if (!proto) return;

  proto.getContext = function getContext(this: any, type: string) {
    const profile = CANVAS_PROFILE_BY_DOC.get(this.ownerDocument);
    const t = String(type || '').toLowerCase();
    if (t === '2d') {
      const ctx: Record<string, any> = {
        canvas: this,
        fillStyle: '#000000',
        strokeStyle: '#000000',
        font: '10px sans-serif',
        textBaseline: 'alphabetic',
        globalAlpha: 1,
        lineWidth: 1,
        fillRect() {},
        strokeRect() {},
        clearRect() {},
        beginPath() {},
        closePath() {},
        moveTo() {},
        lineTo() {},
        arc() {},
        fill() {},
        stroke() {},
        save() {},
        restore() {},
        translate() {},
        rotate() {},
        scale() {},
        fillText() {},
        strokeText() {},
        measureText(text: string) {
          return { width: String(text || '').length * 7 };
        },
        getImageData(_x: number, _y: number, w: number, h: number) {
          const width = Math.max(1, Number(w) || 1);
          const height = Math.max(1, Number(h) || 1);
          return { width, height, data: new Uint8ClampedArray(width * height * 4) };
        },
        putImageData() {},
        createLinearGradient() {
          return { addColorStop() {} };
        },
      };
      return ctx;
    }

    if (t === 'webgl' || t === 'webgl2' || t === 'experimental-webgl') {
      const isChrome = (profile?.impitBrowser ?? 'chrome') === 'chrome';
      const isWebGL2 = t === 'webgl2';
      const vendor = profile?.webglVendor ?? 'Google Inc. (NVIDIA)';
      const renderer = profile?.webglRenderer ?? 'ANGLE (NVIDIA, Direct3D11)';
      return {
        canvas: this,
        VENDOR: 7936,
        RENDERER: 7937,
        VERSION: 7938,
        SHADING_LANGUAGE_VERSION: 35724,
        getExtension(name: string) {
          if (name === 'WEBGL_debug_renderer_info') {
            return {
              UNMASKED_VENDOR_WEBGL: 37445,
              UNMASKED_RENDERER_WEBGL: 37446,
            };
          }
          return {};
        },
        getSupportedExtensions() {
          return ['WEBGL_debug_renderer_info', 'OES_texture_float', 'EXT_blend_minmax'];
        },
        getParameter(param: number) {
          if (param === 37445 || param === 7936) return vendor;
          if (param === 37446 || param === 7937) return renderer;
          if (param === 7938) {
            return isChrome
              ? (isWebGL2 ? 'WebGL 2.0 (OpenGL ES 3.0 Chromium)' : 'WebGL 1.0 (OpenGL ES 2.0 Chromium)')
              : (isWebGL2 ? 'WebGL 2.0' : 'WebGL 1.0');
          }
          if (param === 35724) {
            return isChrome
              ? (isWebGL2
                  ? 'WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)'
                  : 'WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)')
              : (isWebGL2 ? 'WebGL GLSL ES 3.00' : 'WebGL GLSL ES 1.0');
          }
          return 0;
        },
        createBuffer() { return {}; },
        bindBuffer() {},
        bufferData() {},
        createProgram() { return {}; },
        createShader() { return {}; },
        shaderSource() {},
        compileShader() {},
        attachShader() {},
        linkProgram() {},
        useProgram() {},
        clearColor() {},
        clear() {},
        viewport() {},
      };
    }
    return null;
  };

  proto.toDataURL = function toDataURL() {
    // Deterministic minimal 1x1 transparent PNG data URL
    return 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
  };
}

export class AegisV8Sandbox {
  readonly context: vm.Context;
  readonly profile: BrowserProfile;
  private readonly aegisDoc: AegisDocument;
  private readonly network: AegisNetworkClient;
  private readonly telemetry: SandboxTelemetrySink;
  private readonly scriptTimeoutMs: number;
  private readonly onNavigate?: (
    url: string,
    reason: 'location.href' | 'location.assign' | 'location.replace',
  ) => void;

  private currentUrl: string;
  private currentScriptSource = 'inline';
  private probeLoggingEnabled = false;
  private disposed = false;
  private readonly timeOrigin = performance.now();
  private readonly localStorageObj: MemoryStorage;
  private readonly sessionStorageObj: MemoryStorage;
  private readonly timers = new Map<number, PendingTimer>();
  private readonly activeSockets = new Set<NodeWebSocket>();
  private nextTimerId = 1;
  private readonly windowListeners = new Map<string, Set<(event: any) => void>>();
  private historyEntries: Array<{ state: any; url: string }> = [];
  private historyIndex = 0;
  private readonly membrane: HostMembrane;
  private pendingRunOnce: (() => unknown) | null = null;
  private runOnceScript!: vm.Script;

  constructor(options: AegisV8SandboxOptions) {
    this.profile = options.profile;
    this.aegisDoc = options.aegisDoc;
    this.network = options.network;
    this.telemetry = options.telemetry;
    this.scriptTimeoutMs = options.scriptTimeoutMs ?? 2000;
    this.currentUrl = options.initialUrl;
    this.onNavigate = options.onNavigate;
    this.historyEntries = [{ state: null, url: options.initialUrl }];
    this.localStorageObj = new MemoryStorage(this.telemetry.localStorage);
    this.sessionStorageObj = new MemoryStorage();

    CANVAS_PROFILE_BY_DOC.set(this.aegisDoc.document, this.profile);
    patchCanvasOnce(this.aegisDoc.document);

    // Create a clean V8 VM context with zero Node.js host globals
    const rawGlobal: Record<string, any> = Object.create(null);
    this.context = vm.createContext(rawGlobal, {
      name: 'aegis-browser-context',
      codeGeneration: {
        strings: true,
        wasm: false,
      },
    });

    // Collect shared host prototypes so guest JS cannot pollute them across pages
    const protectedPrototypes = new Set<object>([
      URL.prototype,
      URLSearchParams.prototype,
      Headers.prototype,
      Blob.prototype,
      FormData.prototype,
      AbortController.prototype,
      AbortSignal.prototype,
      TextEncoder.prototype,
      TextDecoder.prototype,
      Promise.prototype,
    ]);
    for (const ctor of Object.values(this.aegisDoc.domClasses)) {
      let proto = ctor?.prototype;
      while (proto && proto !== Object.prototype) {
        protectedPrototypes.add(proto);
        proto = Object.getPrototypeOf(proto);
      }
    }
    this.membrane = createHostMembrane(this.context, protectedPrototypes);

    this.initializeGlobals();
    const vmWindow = vm.runInContext('globalThis', this.context);
    this.aegisDoc.attachWindow(vmWindow);
    this.probeLoggingEnabled = true;
  }

  private recordProbe(property: string): void {
    if (!this.probeLoggingEnabled || this.disposed) return;
    if (this.telemetry.evasionProbes.length < 300) {
      this.telemetry.evasionProbes.push({
        timestamp: Date.now(),
        property,
        source: this.currentScriptSource,
      });
    }
  }

  private recordDynamicScript(
    kind: 'eval' | 'function',
    code: string,
    startedAt: number,
    durationMs: number,
    error?: string,
  ): void {
    this.telemetry.scripts.push({
      source: kind === 'eval' ? 'eval' : 'Function',
      kind,
      codeSnippet: code.slice(0, 2048),
      codeLength: code.length,
      startedAt,
      durationMs: Math.round(durationMs * 100) / 100,
      error,
    });
  }

  private parseUrlSafe(urlStr: string): URL {
    try {
      return new URL(urlStr);
    } catch {
      return new URL('about:blank');
    }
  }

  private resolveUrl(target: string): string {
    try {
      return new URL(target, this.currentUrl).toString();
    } catch {
      return target;
    }
  }

  private requestNavigate(
    target: string,
    reason: 'location.href' | 'location.assign' | 'location.replace',
  ): void {
    const resolved = this.resolveUrl(String(target ?? ''));
    if (!resolved || resolved === this.currentUrl) return;
    this.currentUrl = resolved;
    this.aegisDoc.setUrl(resolved);
    this.onNavigate?.(resolved, reason);
  }

  private scheduleTimer(
    callback: unknown,
    delay: number,
    isInterval: boolean,
    args: unknown[],
  ): number {
    if (this.disposed) return 0;
    const id = this.nextTimerId++;
    const delayMs = Math.max(0, Number(delay) || 0);

    const runCallback = () => {
      if (this.disposed) return;
      const entry = this.timers.get(id);
      if (!entry || entry.done) return;
      if (!isInterval) {
        entry.done = true;
        this.timers.delete(id);
      }
      const startPerf = performance.now();
      const startedAt = Date.now();
      try {
        if (typeof callback === 'function') {
          this.runWithTimeout(() => {
            (callback as (...a: unknown[]) => unknown).apply(this.context, args);
          });
        } else if (typeof callback === 'string') {
          this.executeScript(callback, 'timer', 'timer');
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.telemetry.errors.push(`Timer error: ${msg}`);
        this.telemetry.scripts.push({
          source: 'timer',
          kind: 'timer',
          codeSnippet: typeof callback === 'string' ? callback.slice(0, 200) : '[timer callback]',
          codeLength: typeof callback === 'string' ? callback.length : 0,
          startedAt,
          durationMs: Math.round((performance.now() - startPerf) * 100) / 100,
          error: msg,
        });
      }
    };

    const handle = isInterval
      ? setInterval(runCallback, Math.max(4, delayMs))
      : setTimeout(runCallback, delayMs);
    handle.unref?.();

    this.timers.set(id, { id, handle, delayMs, isInterval, done: false });
    return id;
  }

  private clearTimerById(id: number): void {
    const entry = this.timers.get(Number(id));
    if (!entry) return;
    entry.done = true;
    if (entry.isInterval) clearInterval(entry.handle);
    else clearTimeout(entry.handle);
    this.timers.delete(entry.id);
  }

  private runWithTimeout<T>(fn: () => T): T {
    // Invoke via private declarative-env const binding so guest JS cannot intercept globalThis setters
    this.pendingRunOnce = fn;
    try {
      return this.runOnceScript.runInContext(this.context, {
        timeout: this.scriptTimeoutMs,
        breakOnSigint: true,
      }) as T;
    } finally {
      this.pendingRunOnce = null;
    }
  }

  private buildLocationObject(): Record<string, any> {
    const self = this;
    const loc: Record<string, any> = {
      assign(url: string) {
        self.requestNavigate(url, 'location.assign');
      },
      replace(url: string) {
        self.requestNavigate(url, 'location.replace');
      },
      reload() {
        self.requestNavigate(self.currentUrl, 'location.assign');
      },
      toString() {
        return self.currentUrl;
      },
    };

    Object.defineProperties(loc, {
      href: {
        enumerable: true,
        configurable: true,
        get: () => self.currentUrl,
        set: (val: string) => self.requestNavigate(val, 'location.href'),
      },
      origin: {
        enumerable: true,
        get: () => self.parseUrlSafe(self.currentUrl).origin,
      },
      protocol: {
        enumerable: true,
        get: () => self.parseUrlSafe(self.currentUrl).protocol,
      },
      host: {
        enumerable: true,
        get: () => self.parseUrlSafe(self.currentUrl).host,
      },
      hostname: {
        enumerable: true,
        get: () => self.parseUrlSafe(self.currentUrl).hostname,
      },
      port: {
        enumerable: true,
        get: () => self.parseUrlSafe(self.currentUrl).port,
      },
      pathname: {
        enumerable: true,
        get: () => self.parseUrlSafe(self.currentUrl).pathname,
        set: (val: string) => {
          const u = self.parseUrlSafe(self.currentUrl);
          u.pathname = String(val);
          self.requestNavigate(u.toString(), 'location.href');
        },
      },
      search: {
        enumerable: true,
        get: () => self.parseUrlSafe(self.currentUrl).search,
        set: (val: string) => {
          const u = self.parseUrlSafe(self.currentUrl);
          u.search = String(val);
          self.requestNavigate(u.toString(), 'location.href');
        },
      },
      hash: {
        enumerable: true,
        get: () => self.parseUrlSafe(self.currentUrl).hash,
        set: (val: string) => {
          const u = self.parseUrlSafe(self.currentUrl);
          u.hash = String(val);
          self.currentUrl = u.toString();
          self.aegisDoc.setUrl(self.currentUrl);
        },
      },
    });

    return loc;
  }

  private buildHistoryObject(): Record<string, any> {
    const self = this;
    return {
      get length() {
        return self.historyEntries.length;
      },
      get state() {
        return self.historyEntries[self.historyIndex]?.state ?? null;
      },
      scrollRestoration: 'auto',
      pushState(state: any, _unused: string, url?: string | URL | null) {
        const nextUrl = url ? self.resolveUrl(String(url)) : self.currentUrl;
        self.historyEntries = self.historyEntries.slice(0, self.historyIndex + 1);
        self.historyEntries.push({ state: state ?? null, url: nextUrl });
        self.historyIndex = self.historyEntries.length - 1;
        self.currentUrl = nextUrl;
        self.aegisDoc.setUrl(nextUrl);
      },
      replaceState(state: any, _unused: string, url?: string | URL | null) {
        const nextUrl = url ? self.resolveUrl(String(url)) : self.currentUrl;
        self.historyEntries[self.historyIndex] = { state: state ?? null, url: nextUrl };
        self.currentUrl = nextUrl;
        self.aegisDoc.setUrl(nextUrl);
      },
      back() {
        if (self.historyIndex > 0) {
          self.historyIndex--;
          self.currentUrl = self.historyEntries[self.historyIndex].url;
          self.aegisDoc.setUrl(self.currentUrl);
        }
      },
      forward() {
        if (self.historyIndex < self.historyEntries.length - 1) {
          self.historyIndex++;
          self.currentUrl = self.historyEntries[self.historyIndex].url;
          self.aegisDoc.setUrl(self.currentUrl);
        }
      },
      go(delta = 0) {
        const nextIdx = self.historyIndex + Number(delta || 0);
        if (nextIdx >= 0 && nextIdx < self.historyEntries.length) {
          self.historyIndex = nextIdx;
          self.currentUrl = self.historyEntries[self.historyIndex].url;
          self.aegisDoc.setUrl(self.currentUrl);
        }
      },
    };
  }

  private async bridgeFetch(input: any, init?: any): Promise<any> {
    const rawUrl = typeof input === 'string' ? input : input?.url ?? String(input);
    const resolved = this.resolveUrl(rawUrl);
    const method = init?.method ?? (typeof input === 'object' ? input?.method : undefined) ?? 'GET';
    const headers: Record<string, string> = {};

    const rawHeaders = this.membrane.unwrap(
      init?.headers ?? (typeof input === 'object' ? input?.headers : undefined),
    );
    if (rawHeaders) {
      if (typeof rawHeaders.forEach === 'function') {
        rawHeaders.forEach((v: string, k: string) => {
          headers[k] = v;
        });
      } else if (Array.isArray(rawHeaders)) {
        for (const [k, v] of rawHeaders) headers[k] = v;
      } else if (typeof rawHeaders === 'object') {
        for (const [k, v] of Object.entries(rawHeaders)) headers[k] = String(v);
      }
    }

    let body: string | Uint8Array | undefined;
    const rawBody = this.membrane.unwrap(init?.body);
    if (rawBody !== undefined && rawBody !== null) {
      if (typeof rawBody === 'string' || rawBody instanceof Uint8Array) {
        body = rawBody;
      } else if (rawBody instanceof URLSearchParams) {
        body = rawBody.toString();
      } else {
        body = String(rawBody);
      }
    }

    const res = await this.network.fetch(resolved, {
      method,
      headers: stripForbiddenRequestHeaders(headers),
      body,
      resourceType: 'fetch',
      referer: this.currentUrl,
    });

    const respHeaders = new Headers(res.headers);
    const bodyText = res.body;

    const makeResponse = () => ({
      ok: res.status >= 200 && res.status < 300,
      status: res.status,
      statusText: res.statusText || (res.status === 200 ? 'OK' : ''),
      url: res.finalUrl,
      redirected: res.redirectChain.length > 0,
      type: 'basic',
      headers: respHeaders,
      bodyUsed: false,
      async text() {
        this.bodyUsed = true;
        return bodyText;
      },
      async json() {
        this.bodyUsed = true;
        return JSON.parse(bodyText);
      },
      async arrayBuffer() {
        this.bodyUsed = true;
        const buf = Buffer.from(bodyText, 'utf8');
        return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
      },
      clone() {
        return makeResponse();
      },
    });

    return makeResponse();
  }

  private bridgeXhrSend(
    method: string,
    url: string,
    headers: Record<string, string>,
    body: string | undefined,
    onDone: (status: number, statusText: string, respHeaders: Record<string, string>, respText: string, finalUrl: string) => void,
    onError: (err: string) => void,
  ): void {
    const resolved = this.resolveUrl(url);
    this.network
      .fetch(resolved, {
        method,
        headers: stripForbiddenRequestHeaders(headers ?? {}),
        body,
        resourceType: 'xhr',
        referer: this.currentUrl,
      })
      .then((res) => {
        if (!this.disposed) {
          onDone(res.status, res.statusText || 'OK', res.headers, res.body, res.finalUrl);
        }
      })
      .catch(() => {
        if (!this.disposed) {
          onError('Network error');
        }
      });
  }

  private bridgeSendBeacon(url: string, data?: any): boolean {
    const resolved = this.resolveUrl(url);
    const send = async () => {
      let body: string | Uint8Array = '';
      const headers: Record<string, string> = {};
      if (data !== undefined && data !== null) {
        if (typeof data === 'string') {
          body = data;
          headers['Content-Type'] = 'text/plain;charset=UTF-8';
        } else if (data instanceof URLSearchParams) {
          body = data.toString();
          headers['Content-Type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
        } else if (typeof FormData !== 'undefined' && data instanceof FormData) {
          const params = new URLSearchParams();
          data.forEach((v, k) => params.append(k, typeof v === 'string' ? v : v.name || ''));
          body = params.toString();
          headers['Content-Type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
        } else if (typeof Blob !== 'undefined' && data instanceof Blob) {
          body = new Uint8Array(await data.arrayBuffer());
          headers['Content-Type'] = data.type || 'application/octet-stream';
        } else if (Object.prototype.toString.call(data) === '[object ArrayBuffer]') {
          body = new Uint8Array(data as ArrayBuffer);
        } else if (ArrayBuffer.isView(data)) {
          body = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        } else {
          body = String(data);
        }
      }
      const payloadBytes =
        typeof body === 'string' ? Buffer.byteLength(body, 'utf8') : body.byteLength;
      const res = await this.network.fetch(resolved, {
        method: 'POST',
        headers,
        body,
        resourceType: 'fetch',
        referer: this.currentUrl,
      });
      if (payloadBytes > 0 && res.record.bodyBytes === 0) {
        res.record.bodyBytes = payloadBytes;
      }
    };
    send().catch(() => {});
    return true;
  }

  private bridgeCreateWebSocket(
    url: string,
    protocols: string | string[] | undefined,
    callbacks: {
      onOpen: () => void;
      onMessage: (data: any) => void;
      onError: (err: string) => void;
      onClose: (code: number, reason: string) => void;
    },
  ): { send: (data: any) => void; close: (code?: number, reason?: string) => void } {
    const resolved = this.resolveUrl(url);
    let parsedWsUrl: URL;
    try {
      parsedWsUrl = new URL(resolved);
    } catch {
      throw new TypeError(`Invalid WebSocket URL: ${url}`);
    }
    if (parsedWsUrl.protocol !== 'ws:' && parsedWsUrl.protocol !== 'wss:') {
      throw new TypeError(`Unsupported WebSocket scheme: ${parsedWsUrl.protocol}`);
    }

    const startedAt = Date.now();
    const startPerf = performance.now();
    const record: NetworkRequestRecord = {
      id: `ws_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      url: resolved,
      method: 'WEBSOCKET',
      resourceType: 'other',
      requestHeaders: { 'user-agent': this.profile.userAgent },
      redirectChain: [],
      finalUrl: resolved,
      startedAt,
      durationMs: 0,
      bodyBytes: 0,
    };
    this.network.requests.push(record);

    const failClosed = (hostError: string) => {
      record.error = hostError;
      record.blocked = true;
      queueMicrotask(() => {
        if (!this.disposed) {
          callbacks.onError('');
          callbacks.onClose(1006, '');
        }
      });
      return { send() {}, close() {} };
    };

    const netClient = this.network as AegisNetworkClient & {
      consumeRequestBudget?: () => void;
      isPrivateNetBlocked?: boolean;
      configuredProxyUrl?: string;
    };

    try {
      netClient.consumeRequestBudget?.();
    } catch (err) {
      return failClosed(err instanceof Error ? err.message : String(err));
    }

    if (netClient.configuredProxyUrl) {
      return failClosed('Blocked direct WebSocket when proxyUrl is configured');
    }

    const wsOptions: NodeWebSocket.ClientOptions & { lookup?: http.ClientRequestArgs['lookup'] } = {
      headers: { 'User-Agent': this.profile.userAgent },
    };

    if (netClient.isPrivateNetBlocked) {
      const cleanHost = parsedWsUrl.hostname.trim().replace(/^\[|\]$/g, '');
      if (!cleanHost) {
        return failClosed('Blocked WebSocket with empty host');
      }
      if (net.isIP(cleanHost) !== 0 && isPrivateIp(cleanHost)) {
        return failClosed(`Blocked private IP WebSocket target: ${cleanHost}`);
      }
      // Pin DNS resolution once and block private/loopback/reserved IPs to prevent DNS rebinding
      wsOptions.lookup = (hostname, opts, cb) => {
        resolvePinnedPublicIp(hostname).then(
          ({ address, family }) => {
            if (opts && typeof opts === 'object' && opts.all) {
              (cb as any)(null, [{ address, family }]);
            } else {
              cb(null, address, family);
            }
          },
          (err) => {
            cb(err instanceof Error ? err : new Error(String(err)), '', 4);
          },
        );
      };
    }

    const ws = protocols
      ? new NodeWebSocket(resolved, protocols, wsOptions)
      : new NodeWebSocket(resolved, wsOptions);
    this.activeSockets.add(ws);

    ws.on('open', () => {
      record.status = 101;
      record.durationMs = Math.round((performance.now() - startPerf) * 100) / 100;
      if (!this.disposed) callbacks.onOpen();
    });
    ws.on('message', (data, isBinary) => {
      if (!this.disposed) {
        callbacks.onMessage(isBinary ? this.membrane.wrap(data) : data.toString('utf8'));
      }
    });
    ws.on('error', (err) => {
      record.error = err.message;
      record.durationMs = Math.round((performance.now() - startPerf) * 100) / 100;
      if (!this.disposed) callbacks.onError('');
    });
    ws.on('close', (code, reason) => {
      this.activeSockets.delete(ws);
      if (!this.disposed) callbacks.onClose(code, reason.toString('utf8'));
    });

    return {
      send: (data: any) => {
        const bytes =
          typeof data === 'string'
            ? Buffer.byteLength(data, 'utf8')
            : data && typeof data.byteLength === 'number'
              ? data.byteLength
              : Buffer.byteLength(String(data ?? ''), 'utf8');
        record.bodyBytes += bytes;
        if (ws.readyState === NodeWebSocket.OPEN) {
          ws.send(data);
        }
      },
      close: (code?: number, reason?: string) => {
        this.activeSockets.delete(ws);
        if (ws.readyState === NodeWebSocket.CONNECTING || ws.readyState === NodeWebSocket.OPEN) {
          ws.close(code, reason);
        }
      },
    };
  }

  private initializeGlobals(): void {
    const ctx = this.context;
    const profile = this.profile;
    const self = this;
    const { wrap, unwrap } = this.membrane;

    // Attach membrane-wrapped document & safe DOM classes
    ctx.document = wrap(this.aegisDoc.document);
    for (const [name, ctor] of Object.entries(this.aegisDoc.domClasses)) {
      ctx[name] = wrap(ctor);
    }

    // Location & History
    const locationObj = wrap(this.buildLocationObject());
    const historyObj = wrap(this.buildHistoryObject());
    Object.defineProperty(ctx, 'location', {
      enumerable: true,
      configurable: true,
      get: wrap(() => locationObj) as () => any,
      set: wrap((val: string) => self.requestNavigate(val, 'location.href')) as (v: any) => void,
    });
    ctx.history = historyObj;
    ctx.localStorage = wrap(this.localStorageObj);
    ctx.sessionStorage = wrap(this.sessionStorageObj);

    // Screen & Viewport
    ctx.screen = wrap({
      width: profile.screen.width,
      height: profile.screen.height,
      availWidth: profile.screen.availWidth,
      availHeight: profile.screen.availHeight,
      availLeft: 0,
      availTop: 0,
      colorDepth: profile.screen.colorDepth,
      pixelDepth: profile.screen.pixelDepth,
      orientation: {
        type: profile.formFactor === 'mobile' ? 'portrait-primary' : 'landscape-primary',
        angle: 0,
      },
    });
    ctx.innerWidth = profile.viewport.width;
    ctx.innerHeight = profile.viewport.height;
    ctx.outerWidth = profile.viewport.width;
    ctx.outerHeight = profile.formFactor === 'mobile' ? profile.viewport.height : profile.viewport.height + 80;
    ctx.devicePixelRatio = profile.viewport.deviceScaleFactor;
    ctx.screenX = 0;
    ctx.screenY = 0;
    ctx.screenLeft = 0;
    ctx.screenTop = 0;
    ctx.scrollX = 0;
    ctx.scrollY = 0;
    ctx.pageXOffset = 0;
    ctx.pageYOffset = 0;

    // Safe Web standard builtins wrapped through the host membrane
    ctx.URL = wrap(URL);
    ctx.URLSearchParams = wrap(URLSearchParams);
    ctx.Headers = wrap(Headers);
    ctx.Blob = wrap(Blob);
    ctx.FormData = wrap(FormData);
    ctx.AbortController = wrap(AbortController);
    ctx.AbortSignal = wrap(AbortSignal);
    ctx.TextEncoder = wrap(TextEncoder);
    ctx.TextDecoder = wrap(TextDecoder);
    ctx.structuredClone = wrap(structuredClone);
    ctx.atob = wrap((s: string) => {
      const decoded = Buffer.from(String(s), 'base64').toString('binary');
      if (!this.disposed && decoded.length >= 16) {
        this.telemetry.scripts.push({
          source: 'atob',
          kind: 'eval',
          codeSnippet: decoded.slice(0, 2048),
          codeLength: decoded.length,
          startedAt: Date.now(),
          durationMs: 0,
        });
      }
      return decoded;
    });
    ctx.btoa = wrap((s: string) => Buffer.from(String(s), 'binary').toString('base64'));

    const observerMap = new WeakMap<object, any>();

    // Temporary bridge object used ONLY during VM bootstrap and deleted immediately after
    const bridge = {
      profile: {
        name: profile.name,
        impitBrowser: profile.impitBrowser,
        formFactor: profile.formFactor,
        userAgent: profile.userAgent,
        appVersion: profile.appVersion,
        platform: profile.platform,
        vendor: profile.vendor,
        language: profile.language,
        languages: [...profile.languages],
        hardwareConcurrency: profile.hardwareConcurrency,
        deviceMemory: profile.deviceMemory,
        maxTouchPoints: profile.maxTouchPoints,
        timezone: profile.timezone,
        viewportWidth: profile.viewport.width,
        viewportHeight: profile.viewport.height,
      },
      recordProbe: (prop: string) => this.recordProbe(prop),
      recordDynamicScript: (
        kind: 'eval' | 'function',
        code: string,
        startedAt: number,
        durationMs: number,
        error?: string,
      ) => this.recordDynamicScript(kind, code, startedAt, durationMs, error),
      nowPerf: () => performance.now() - this.timeOrigin,
      timeOrigin: Date.now(),
      randomUUID: () => crypto.randomUUID(),
      getRandomValues: (arr: ArrayBufferView) => wrap(crypto.getRandomValues(unwrap(arr) as NodeJS.ArrayBufferView)),
      subtle: wrap(crypto.webcrypto?.subtle),
      logConsole: (level: string, args: unknown[]) => {
        const serialized = args.map((a) => {
          if (typeof a === 'string') return a;
          try {
            return JSON.stringify(a);
          } catch {
            return String(a);
          }
        });
        if (this.telemetry.consoleLogs.length < 500) {
          this.telemetry.consoleLogs.push({ level, args: serialized, timestamp: Date.now() });
        }
      },
      scheduleTimer: (cb: unknown, delay: number, isInterval: boolean, args: unknown[]) =>
        this.scheduleTimer(cb, delay, isInterval, args),
      clearTimer: (id: number) => this.clearTimerById(id),
      fetch: (input: any, init?: any) => wrap(this.bridgeFetch(unwrap(input), init)),
      xhrSend: (
        method: string,
        url: string,
        headers: Record<string, string>,
        body: string | undefined,
        onDone: any,
        onError: any,
      ) => this.bridgeXhrSend(method, url, headers, body, onDone, onError),
      sendBeacon: (url: string, data?: any) => this.bridgeSendBeacon(url, unwrap(data)),
      createWebSocket: (url: string, protocols: any, callbacks: any) =>
        this.bridgeCreateWebSocket(url, protocols, callbacks),
      getComputedStyle: (el: any) => {
        const styles = this.aegisDoc.getComputedStyle(unwrap(el));
        return wrap({
          ...styles,
          getPropertyValue(prop: string) {
            return styles[String(prop).toLowerCase()] ?? '';
          },
        });
      },
      getBoundingClientRect: (el: any) => wrap(this.aegisDoc.getBoundingClientRect(unwrap(el))),
      registerMutationObserver: (entry: any) => {
        const hostEntry = {
          target: unwrap(entry.target),
          options: entry.options,
          callback: (records: any[]) => entry.callback(wrap(records)),
        };
        observerMap.set(entry, hostEntry);
        this.aegisDoc.registerObserver(hostEntry);
      },
      unregisterMutationObserver: (entry: any) => {
        const hostEntry = observerMap.get(entry);
        if (hostEntry) {
          this.aegisDoc.unregisterObserver(hostEntry);
          observerMap.delete(entry);
        }
      },
      addWindowListener: (type: string, fn: (e: any) => void) => {
        let set = this.windowListeners.get(type);
        if (!set) {
          set = new Set();
          this.windowListeners.set(type, set);
        }
        set.add(fn);
      },
      removeWindowListener: (type: string, fn: (e: any) => void) => {
        this.windowListeners.get(type)?.delete(fn);
      },
      dispatchWindowEvent: (evt: any) => {
        const wrappedEvt = wrap(evt);
        const type = wrappedEvt?.type;
        if (!type) return true;
        const set = this.windowListeners.get(type);
        if (set) {
          for (const fn of Array.from(set)) {
            try {
              fn.call(this.context, wrappedEvt);
            } catch (err) {
              this.telemetry.errors.push(
                `Window event '${type}' error: ${err instanceof Error ? err.message : String(err)}`,
              );
            }
          }
        }
        const handlerProp = `on${type}`;
        if (typeof (this.context as any)[handlerProp] === 'function') {
          try {
            (this.context as any)[handlerProp].call(this.context, wrappedEvt);
          } catch (err) {
            this.telemetry.errors.push(
              `Window on${type} error: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
        return true;
      },
      invokePendingRunOnce: () => {
        const fn = this.pendingRunOnce;
        this.pendingRunOnce = null;
        return fn ? fn() : undefined;
      },
    };

    ctx.__aegisBridge = wrap(bridge);

    // Bind a non-global lexical const invoker for runWithTimeout (invisible to globalThis inspection/setters)
    const runOnceIdent = `__aegisRun_${crypto.randomBytes(8).toString('hex')}`;
    vm.runInContext(
      `const ${runOnceIdent} = (() => { const invoke = globalThis.__aegisBridge.invokePendingRunOnce; return () => invoke(); })();`,
      this.context,
      { timeout: 1000 },
    );
    this.runOnceScript = new vm.Script(`${runOnceIdent}();`, { filename: 'aegis-run-once.js' });

    // Run bootstrap INSIDE the V8 realm so all exposed functions belong to the VM realm
    // (preventing host Function escape & enabling native-like Function.prototype.toString + eval/Function hooks)
    const bootstrapCode = `
      (function(B) {
        delete globalThis.__aegisBridge;
        const P = B.profile;

        // Self-references
        globalThis.window = globalThis;
        globalThis.self = globalThis;
        globalThis.top = globalThis;
        globalThis.parent = globalThis;
        globalThis.frames = globalThis;

        // Native-like Function.prototype.toString registry
        const nativeFnNames = new WeakMap();
        const origFnToString = Function.prototype.toString;
        function markNative(fn, name) {
          nativeFnNames.set(fn, name || fn.name || '');
          return fn;
        }
        Function.prototype.toString = markNative(function toString() {
          if (nativeFnNames.has(this)) {
            return 'function ' + nativeFnNames.get(this) + '() { [native code] }';
          }
          return origFnToString.call(this);
        }, 'toString');

        // Hook eval & Function inside V8 realm for defensive security telemetry
        const origEval = globalThis.eval;
        globalThis.eval = markNative(function eval(code) {
          if (typeof code !== 'string') return code;
          const startedAt = Date.now();
          const t0 = B.nowPerf();
          try {
            const res = origEval(code);
            B.recordDynamicScript('eval', code, startedAt, B.nowPerf() - t0);
            return res;
          } catch (err) {
            B.recordDynamicScript('eval', code, startedAt, B.nowPerf() - t0, err && err.message ? err.message : String(err));
            throw err;
          }
        }, 'eval');

        const OrigFunction = globalThis.Function;
        const HookedFunction = markNative(function Function(...args) {
          const code = args.map(String).join(', ');
          const startedAt = Date.now();
          const t0 = B.nowPerf();
          try {
            const fn = OrigFunction(...args);
            B.recordDynamicScript('function', code, startedAt, B.nowPerf() - t0);
            return fn;
          } catch (err) {
            B.recordDynamicScript('function', code, startedAt, B.nowPerf() - t0, err && err.message ? err.message : String(err));
            throw err;
          }
        }, 'Function');
        HookedFunction.prototype = OrigFunction.prototype;
        OrigFunction.prototype.constructor = HookedFunction;
        globalThis.Function = HookedFunction;

        // Window event target API
        globalThis.addEventListener = markNative(function addEventListener(type, fn) {
          if (typeof fn === 'function') B.addWindowListener(String(type), fn);
        }, 'addEventListener');
        globalThis.removeEventListener = markNative(function removeEventListener(type, fn) {
          if (typeof fn === 'function') B.removeWindowListener(String(type), fn);
        }, 'removeEventListener');
        globalThis.dispatchEvent = markNative(function dispatchEvent(evt) {
          return B.dispatchWindowEvent(evt);
        }, 'dispatchEvent');

        // Timers & microtasks (all VM-realm wrapped)
        globalThis.setTimeout = markNative(function setTimeout(cb, delay, ...args) {
          return B.scheduleTimer(cb, delay, false, args);
        }, 'setTimeout');
        globalThis.clearTimeout = markNative(function clearTimeout(id) {
          B.clearTimer(id);
        }, 'clearTimeout');
        globalThis.setInterval = markNative(function setInterval(cb, delay, ...args) {
          return B.scheduleTimer(cb, delay, true, args);
        }, 'setInterval');
        globalThis.clearInterval = markNative(function clearInterval(id) {
          B.clearTimer(id);
        }, 'clearInterval');
        globalThis.requestAnimationFrame = markNative(function requestAnimationFrame(cb) {
          return B.scheduleTimer(() => cb(B.nowPerf()), 16, false, []);
        }, 'requestAnimationFrame');
        globalThis.cancelAnimationFrame = markNative(function cancelAnimationFrame(id) {
          B.clearTimer(id);
        }, 'cancelAnimationFrame');
        globalThis.queueMicrotask = markNative(function queueMicrotask(cb) {
          Promise.resolve().then(cb);
        }, 'queueMicrotask');

        // Console
        globalThis.console = {
          log: markNative(function log(...args) { B.logConsole('log', args); }, 'log'),
          info: markNative(function info(...args) { B.logConsole('info', args); }, 'info'),
          warn: markNative(function warn(...args) { B.logConsole('warn', args); }, 'warn'),
          error: markNative(function error(...args) { B.logConsole('error', args); }, 'error'),
          debug: markNative(function debug(...args) { B.logConsole('debug', args); }, 'debug'),
          trace: markNative(function trace(...args) { B.logConsole('trace', args); }, 'trace'),
          dir: markNative(function dir(...args) { B.logConsole('dir', args); }, 'dir'),
          table: markNative(function table(...args) { B.logConsole('table', args); }, 'table'),
        };

        // Performance & Crypto
        globalThis.performance = {
          timeOrigin: B.timeOrigin,
          now: markNative(function now() { return B.nowPerf(); }, 'now'),
          mark: markNative(function mark() {}, 'mark'),
          measure: markNative(function measure() {}, 'measure'),
          getEntries: markNative(function getEntries() { return []; }, 'getEntries'),
          getEntriesByType: markNative(function getEntriesByType() { return []; }, 'getEntriesByType'),
          getEntriesByName: markNative(function getEntriesByName() { return []; }, 'getEntriesByName'),
          timing: { navigationStart: B.timeOrigin },
        };

        globalThis.crypto = {
          getRandomValues: markNative(function getRandomValues(arr) { return B.getRandomValues(arr); }, 'getRandomValues'),
          randomUUID: markNative(function randomUUID() { return B.randomUUID(); }, 'randomUUID'),
          subtle: B.subtle,
        };

        // Intl.DateTimeFormat + Date.getTimezoneOffset coherence (preserves explicit caller timeZone)
        if (typeof Intl !== 'undefined' && Intl.DateTimeFormat) {
          const OrigDTF = Intl.DateTimeFormat;
          const origResolved = OrigDTF.prototype.resolvedOptions;
          const explicitTzSet = new WeakSet();
          const WrappedDTF = markNative(function DateTimeFormat(locales, options) {
            const inst = new OrigDTF(locales, options);
            if (options && options.timeZone) explicitTzSet.add(inst);
            return inst;
          }, 'DateTimeFormat');
          WrappedDTF.prototype = OrigDTF.prototype;
          WrappedDTF.supportedLocalesOf = OrigDTF.supportedLocalesOf;
          OrigDTF.prototype.resolvedOptions = markNative(function resolvedOptions() {
            const opts = origResolved.call(this);
            if (!explicitTzSet.has(this)) opts.timeZone = P.timezone;
            return opts;
          }, 'resolvedOptions');
          Intl.DateTimeFormat = WrappedDTF;

          // Align Date.prototype.getTimezoneOffset() with P.timezone (handles DST accurately)
          const tzFmt = new OrigDTF('en-US', { timeZone: P.timezone, timeZoneName: 'shortOffset' });
          Date.prototype.getTimezoneOffset = markNative(function getTimezoneOffset() {
            const parts = tzFmt.formatToParts(this);
            const tzPart = parts.find(p => p.type === 'timeZoneName');
            const m = tzPart && tzPart.value ? tzPart.value.match(/GMT([+\\-\\u2212])(\\d{1,2})(?::(\\d{2}))?/) : null;
            if (!m) return 0;
            const sign = m[1] === '+' ? -1 : 1;
            return sign * (Number(m[2]) * 60 + Number(m[3] || 0));
          }, 'getTimezoneOffset');
        }

        // Profile-consistent Navigator on Navigator.prototype with non-Array PluginArray/MimeTypeArray
        const isChrome = P.impitBrowser === 'chrome';
        const isFirefox = P.impitBrowser === 'firefox';
        const isMobile = P.formFactor === 'mobile';
        const chromePlugins = [
          { name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 2 },
          { name: 'Chrome PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 2 },
          { name: 'Chromium PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 2 },
          { name: 'Microsoft Edge PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 2 },
          { name: 'WebKit built-in PDF', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 2 },
        ];
        const pluginList = isMobile ? [] : chromePlugins;
        function PluginArray() {}
        PluginArray.prototype[Symbol.toStringTag] = 'PluginArray';
        PluginArray.prototype.item = markNative(function item(i) { return pluginList[i] || null; }, 'item');
        PluginArray.prototype.namedItem = markNative(function namedItem(n) { return pluginList.find(p => p.name === n) || null; }, 'namedItem');
        PluginArray.prototype.refresh = markNative(function refresh() {}, 'refresh');
        PluginArray.prototype[Symbol.iterator] = function* () { yield* pluginList; };
        const pluginsArray = Object.create(PluginArray.prototype);
        for (let i = 0; i < pluginList.length; i++) pluginsArray[i] = pluginList[i];
        Object.defineProperty(pluginsArray, 'length', { value: pluginList.length, enumerable: false });
        globalThis.PluginArray = PluginArray;

        const mimeTypesList = isMobile ? [] : [
          { type: 'application/pdf', suffixes: 'pdf', description: 'Portable Document Format' },
          { type: 'text/pdf', suffixes: 'pdf', description: 'Portable Document Format' },
        ];
        function MimeTypeArray() {}
        MimeTypeArray.prototype[Symbol.toStringTag] = 'MimeTypeArray';
        MimeTypeArray.prototype.item = markNative(function item(i) { return mimeTypesList[i] || null; }, 'item');
        MimeTypeArray.prototype.namedItem = markNative(function namedItem(n) { return mimeTypesList.find(m => m.type === n) || null; }, 'namedItem');
        MimeTypeArray.prototype[Symbol.iterator] = function* () { yield* mimeTypesList; };
        const mimeTypesArray = Object.create(MimeTypeArray.prototype);
        for (let i = 0; i < mimeTypesList.length; i++) mimeTypesArray[i] = mimeTypesList[i];
        Object.defineProperty(mimeTypesArray, 'length', { value: mimeTypesList.length, enumerable: false });
        globalThis.MimeTypeArray = MimeTypeArray;

        function Navigator() {}
        Navigator.prototype[Symbol.toStringTag] = 'Navigator';
        globalThis.Navigator = Navigator;
        const nav = Object.create(Navigator.prototype);
        const defineNavProp = (prop, getter) => {
          Object.defineProperty(Navigator.prototype, prop, {
            enumerable: true,
            configurable: true,
            get: markNative(getter, 'get ' + prop),
          });
        };

        defineNavProp('userAgent', () => { B.recordProbe('navigator.userAgent'); return P.userAgent; });
        defineNavProp('appVersion', () => P.appVersion);
        defineNavProp('appName', () => 'Netscape');
        defineNavProp('appCodeName', () => 'Mozilla');
        defineNavProp('product', () => 'Gecko');
        defineNavProp('productSub', () => (isChrome ? '20030107' : '20100101'));
        defineNavProp('platform', () => { B.recordProbe('navigator.platform'); return P.platform; });
        defineNavProp('vendor', () => P.vendor);
        defineNavProp('language', () => P.language);
        defineNavProp('languages', () => { B.recordProbe('navigator.languages'); return Object.freeze([...P.languages]); });
        defineNavProp('hardwareConcurrency', () => { B.recordProbe('navigator.hardwareConcurrency'); return P.hardwareConcurrency; });
        defineNavProp('maxTouchPoints', () => P.maxTouchPoints);
        defineNavProp('webdriver', () => { B.recordProbe('navigator.webdriver'); return false; });
        defineNavProp('cookieEnabled', () => true);
        defineNavProp('onLine', () => true);
        defineNavProp('doNotTrack', () => null);
        defineNavProp('pdfViewerEnabled', () => true);
        defineNavProp('plugins', () => { B.recordProbe('navigator.plugins'); return pluginsArray; });
        defineNavProp('mimeTypes', () => mimeTypesArray);
        if (isChrome) {
          Navigator.prototype.getBattery = markNative(function getBattery() {
            return Promise.resolve({
              charging: true,
              chargingTime: 0,
              dischargingTime: Infinity,
              level: 1,
              addEventListener: markNative(function addEventListener() {}, 'addEventListener'),
              removeEventListener: markNative(function removeEventListener() {}, 'removeEventListener'),
            });
          }, 'getBattery');
        }
        nav.permissions = {
          query: markNative(function query(desc) {
            B.recordProbe('navigator.permissions.query');
            const name = desc && desc.name ? String(desc.name) : '';
            return Promise.resolve({
              state: name === 'notifications' ? 'default' : 'granted',
              name,
              onchange: null,
            });
          }, 'query'),
        };
        nav.mediaDevices = {
          enumerateDevices: markNative(function enumerateDevices() {
            return Promise.resolve([]);
          }, 'enumerateDevices'),
          getUserMedia: markNative(function getUserMedia() {
            return Promise.reject(new Error('Permission denied'));
          }, 'getUserMedia'),
          addEventListener: markNative(function addEventListener() {}, 'addEventListener'),
          removeEventListener: markNative(function removeEventListener() {}, 'removeEventListener'),
        };
        nav.sendBeacon = markNative(function sendBeacon(url, data) {
          return B.sendBeacon(String(url), data);
        }, 'sendBeacon');

        if (isChrome) {
          const chPlatform = P.name.includes('android') ? 'Android' : P.name.includes('linux') ? 'Linux' : 'Windows';
          const chBrands = [
            { brand: 'Google Chrome', version: '131' },
            { brand: 'Chromium', version: '131' },
            { brand: 'Not_A Brand', version: '24' },
          ];
          const chFullVersionList = [
            { brand: 'Google Chrome', version: '131.0.0.0' },
            { brand: 'Chromium', version: '131.0.0.0' },
            { brand: 'Not_A Brand', version: '24.0.0.0' },
          ];
          defineNavProp('deviceMemory', () => P.deviceMemory);
          defineNavProp('connection', () => ({
            effectiveType: '4g',
            rtt: isMobile ? 100 : 50,
            downlink: isMobile ? 5 : 10,
            saveData: false,
            onchange: null,
            addEventListener: markNative(function addEventListener() {}, 'addEventListener'),
            removeEventListener: markNative(function removeEventListener() {}, 'removeEventListener'),
            dispatchEvent: markNative(function dispatchEvent() { return false; }, 'dispatchEvent'),
          }));
          defineNavProp('userAgentData', () => {
            B.recordProbe('navigator.userAgentData');
            return {
              brands: chBrands.map(b => ({ ...b })),
              mobile: isMobile,
              platform: chPlatform,
              getHighEntropyValues: markNative(function getHighEntropyValues() {
                return Promise.resolve({
                  architecture: isMobile ? '' : 'x86',
                  bitness: isMobile ? '' : '64',
                  brands: chBrands.map(b => ({ ...b })),
                  fullVersionList: chFullVersionList.map(b => ({ ...b })),
                  mobile: isMobile,
                  model: isMobile ? 'Pixel 8' : '',
                  platform: chPlatform,
                  platformVersion: isMobile ? '14.0.0' : chPlatform === 'Windows' ? '15.0.0' : '6.8.0',
                  uaFullVersion: '131.0.0.0',
                });
              }, 'getHighEntropyValues'),
              toJSON: markNative(function toJSON() {
                return { brands: chBrands.map(b => ({ ...b })), mobile: isMobile, platform: chPlatform };
              }, 'toJSON'),
            };
          });
        } else if (isFirefox) {
          defineNavProp('oscpu', () => (P.name.includes('linux') ? 'Linux x86_64' : 'Windows NT 10.0; Win64; x64'));
          defineNavProp('buildID', () => '20181001000000');
        }
        if (isMobile) {
          globalThis.ontouchstart = null;
        }
        globalThis.navigator = nav;

        // Ensure document visibility/focus stubs are present even if document didn't define them
        if (globalThis.document) {
          if (typeof globalThis.document.hidden !== 'boolean') {
            Object.defineProperty(globalThis.document, 'hidden', {
              configurable: true,
              get: markNative(function hidden() { return false; }, 'get hidden'),
            });
          }
          if (typeof globalThis.document.visibilityState !== 'string') {
            Object.defineProperty(globalThis.document, 'visibilityState', {
              configurable: true,
              get: markNative(function visibilityState() { return 'visible'; }, 'get visibilityState'),
            });
          }
          if (typeof globalThis.document.hasFocus !== 'function') {
            globalThis.document.hasFocus = markNative(function hasFocus() { return true; }, 'hasFocus');
          }
        }

        // Notification & SpeechSynthesis stubs (coherent with permissions.query('notifications'))
        const NotificationCtor = markNative(function Notification(title, options) {
          if (!(this instanceof NotificationCtor)) {
            throw new TypeError("Failed to construct 'Notification': Please use the 'new' operator.");
          }
          this.title = String(title ?? '');
          this.body = options && options.body ? String(options.body) : '';
          this.close = markNative(function close() {}, 'close');
        }, 'Notification');
        NotificationCtor.permission = 'default';
        NotificationCtor.requestPermission = markNative(function requestPermission() {
          return Promise.resolve('default');
        }, 'requestPermission');
        globalThis.Notification = NotificationCtor;

        globalThis.speechSynthesis = {
          pending: false,
          speaking: false,
          paused: false,
          onvoiceschanged: null,
          getVoices: markNative(function getVoices() { return []; }, 'getVoices'),
          speak: markNative(function speak() {}, 'speak'),
          cancel: markNative(function cancel() {}, 'cancel'),
          pause: markNative(function pause() {}, 'pause'),
          resume: markNative(function resume() {}, 'resume'),
        };

        // window.chrome (Chrome-only; completely absent on Firefox so 'chrome' in window === false)
        if (isChrome) {
          const chromeObj = {
            runtime: {
              id: undefined,
              connect: markNative(function connect() {}, 'connect'),
              sendMessage: markNative(function sendMessage() {}, 'sendMessage'),
            },
            app: {
              isInstalled: false,
              InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
              RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
              getDetails: markNative(function getDetails() { return null; }, 'getDetails'),
              getIsInstalled: markNative(function getIsInstalled() { return false; }, 'getIsInstalled'),
              runningState: markNative(function runningState() { return 'cannot_run'; }, 'runningState'),
            },
            csi: markNative(function csi() { return { startE: B.timeOrigin, onloadT: B.timeOrigin + 12, pageT: 18, tran: 15 }; }, 'csi'),
            loadTimes: markNative(function loadTimes() {
              const nowSec = B.timeOrigin / 1000;
              return {
                commitLoadTime: nowSec,
                connectionInfo: 'h2',
                finishDocumentLoadTime: nowSec + 0.01,
                finishLoadTime: nowSec + 0.015,
                firstPaintAfterLoadTime: 0,
                firstPaintTime: nowSec + 0.015,
                navigationType: 'Other',
                npnNegotiatedProtocol: 'h2',
                requestTime: nowSec,
                startLoadTime: nowSec,
                wasAlternateProtocolAvailable: false,
                wasFetchedViaSpdy: true,
                wasNpnNegotiated: true,
              };
            }, 'loadTimes'),
          };
          Object.defineProperty(globalThis, 'chrome', {
            enumerable: true,
            configurable: true,
            get: markNative(function getChrome() {
              B.recordProbe('window.chrome');
              return chromeObj;
            }, 'get chrome'),
          });
        }

        // fetch & XMLHttpRequest
        globalThis.fetch = markNative(function fetch(input, init) {
          return B.fetch(input, init);
        }, 'fetch');

        class XMLHttpRequest {
          constructor() {
            this.UNSENT = 0;
            this.OPENED = 1;
            this.HEADERS_RECEIVED = 2;
            this.LOADING = 3;
            this.DONE = 4;
            this.readyState = 0;
            this.status = 0;
            this.statusText = '';
            this.responseText = '';
            this.response = '';
            this.responseURL = '';
            this.responseType = '';
            this.onreadystatechange = null;
            this.onload = null;
            this.onerror = null;
            this.onloadend = null;
            this._method = 'GET';
            this._url = '';
            this._headers = {};
            this._respHeaders = {};
            this._listeners = new Map();
          }
          addEventListener(type, fn) {
            if (!this._listeners.has(type)) this._listeners.set(type, new Set());
            this._listeners.get(type).add(fn);
          }
          removeEventListener(type, fn) {
            this._listeners.get(type)?.delete(fn);
          }
          _fire(type) {
            const evt = { type, target: this, currentTarget: this };
            const onProp = this['on' + type];
            if (typeof onProp === 'function') {
              try { onProp.call(this, evt); } catch {}
            }
            const set = this._listeners.get(type);
            if (set) {
              for (const fn of set) {
                try { fn.call(this, evt); } catch {}
              }
            }
          }
          open(method, url) {
            this._method = String(method || 'GET').toUpperCase();
            this._url = String(url || '');
            this.readyState = 1;
            this._fire('readystatechange');
          }
          setRequestHeader(name, value) {
            this._headers[String(name)] = String(value);
          }
          getResponseHeader(name) {
            return this._respHeaders[String(name).toLowerCase()] ?? null;
          }
          getAllResponseHeaders() {
            return Object.entries(this._respHeaders).map(([k, v]) => k + ': ' + v).join('\\r\\n');
          }
          abort() {
            this.readyState = 0;
          }
          send(body) {
            const payload = body !== undefined && body !== null ? String(body) : undefined;
            B.xhrSend(
              this._method,
              this._url,
              this._headers,
              payload,
              (status, statusText, respHeaders, respText, finalUrl) => {
                this.status = status;
                this.statusText = statusText;
                this._respHeaders = respHeaders || {};
                this.responseText = respText;
                this.responseURL = finalUrl;
                if (this.responseType === 'json') {
                  try { this.response = JSON.parse(respText); } catch { this.response = null; }
                } else {
                  this.response = respText;
                }
                this.readyState = 4;
                this._fire('readystatechange');
                this._fire('load');
                this._fire('loadend');
              },
              () => {
                this.status = 0;
                this.readyState = 4;
                this._fire('readystatechange');
                this._fire('error');
                this._fire('loadend');
              }
            );
          }
        }
        globalThis.XMLHttpRequest = XMLHttpRequest;

        class WebSocket {
          constructor(url, protocols) {
            this.CONNECTING = 0;
            this.OPEN = 1;
            this.CLOSING = 2;
            this.CLOSED = 3;
            this.url = String(url || '');
            this.readyState = 0;
            this.onopen = null;
            this.onmessage = null;
            this.onerror = null;
            this.onclose = null;
            this._listeners = new Map();
            this._handle = B.createWebSocket(this.url, protocols, {
              onOpen: () => {
                this.readyState = 1;
                this._fire('open');
              },
              onMessage: (data) => {
                this._fire('message', { data });
              },
              onError: (message) => {
                this._fire('error', { message });
              },
              onClose: (code, reason) => {
                this.readyState = 3;
                this._fire('close', { code, reason, wasClean: code === 1000 });
              },
            });
          }
          addEventListener(type, fn) {
            if (!this._listeners.has(type)) this._listeners.set(type, new Set());
            this._listeners.get(type).add(fn);
          }
          removeEventListener(type, fn) {
            this._listeners.get(type)?.delete(fn);
          }
          _fire(type, extra) {
            const evt = Object.assign({ type, target: this, currentTarget: this }, extra);
            const onProp = this['on' + type];
            if (typeof onProp === 'function') {
              try { onProp.call(this, evt); } catch {}
            }
            const set = this._listeners.get(type);
            if (set) {
              for (const fn of set) {
                try { fn.call(this, evt); } catch {}
              }
            }
          }
          send(data) {
            this._handle.send(data);
          }
          close(code, reason) {
            if (this.readyState === 3) return;
            this.readyState = 2;
            this._handle.close(code, reason);
          }
        }
        WebSocket.CONNECTING = 0;
        WebSocket.OPEN = 1;
        WebSocket.CLOSING = 2;
        WebSocket.CLOSED = 3;
        globalThis.WebSocket = WebSocket;

        // Observers
        class MutationObserver {
          constructor(callback) {
            this._callback = callback;
            this._entries = [];
          }
          observe(target, options = {}) {
            const entry = {
              target,
              options: {
                childList: !!options.childList,
                attributes: !!options.attributes,
                subtree: !!options.subtree,
                characterData: !!options.characterData,
              },
              callback: (records) => this._callback(records, this),
            };
            this._entries.push(entry);
            B.registerMutationObserver(entry);
          }
          disconnect() {
            for (const e of this._entries) B.unregisterMutationObserver(e);
            this._entries = [];
          }
          takeRecords() { return []; }
        }
        globalThis.MutationObserver = MutationObserver;

        class ResizeObserver {
          constructor(callback) { this._callback = callback; }
          observe(target) {
            const rect = B.getBoundingClientRect(target);
            queueMicrotask(() => {
              try { this._callback([{ target, contentRect: rect }], this); } catch {}
            });
          }
          unobserve() {}
          disconnect() {}
        }
        globalThis.ResizeObserver = ResizeObserver;

        class IntersectionObserver {
          constructor(callback) { this._callback = callback; }
          observe(target) {
            const rect = B.getBoundingClientRect(target);
            const visible = rect.width > 0 && rect.height > 0;
            queueMicrotask(() => {
              try {
                this._callback([{
                  target,
                  isIntersecting: visible,
                  intersectionRatio: visible ? 1 : 0,
                  boundingClientRect: rect,
                  intersectionRect: rect,
                }], this);
              } catch {}
            });
          }
          unobserve() {}
          disconnect() {}
          takeRecords() { return []; }
        }
        globalThis.IntersectionObserver = IntersectionObserver;

        // Style & Media Queries
        globalThis.getComputedStyle = markNative(function getComputedStyle(el) {
          return B.getComputedStyle(el);
        }, 'getComputedStyle');

        globalThis.matchMedia = markNative(function matchMedia(query) {
          const q = String(query || '').toLowerCase();
          let matches = false;
          const minW = q.match(/min-width\\s*:\\s*(\\d+)px/);
          const maxW = q.match(/max-width\\s*:\\s*(\\d+)px/);
          if (minW) matches = P.viewportWidth >= Number(minW[1]);
          else if (maxW) matches = P.viewportWidth <= Number(maxW[1]);
          else if (q.includes('prefers-color-scheme: light')) matches = true;
          else if (q.includes('pointer: coarse') || q.includes('hover: none')) matches = isMobile;
          else if (q.includes('pointer: fine') || q.includes('hover: hover')) matches = !isMobile;
          else if (q.includes('orientation: portrait')) matches = isMobile;
          else if (q.includes('orientation: landscape')) matches = !isMobile;
          return {
            matches,
            media: String(query || ''),
            onchange: null,
            addListener() {},
            removeListener() {},
            addEventListener() {},
            removeEventListener() {},
            dispatchEvent() { return false; },
          };
        }, 'matchMedia');

        // Dialog / Window interaction stubs
        globalThis.alert = markNative(function alert(msg) { B.logConsole('alert', [String(msg ?? '')]); }, 'alert');
        globalThis.confirm = markNative(function confirm() { return false; }, 'confirm');
        globalThis.prompt = markNative(function prompt() { return null; }, 'prompt');
        globalThis.scrollTo = markNative(function scrollTo() {}, 'scrollTo');
        globalThis.scrollBy = markNative(function scrollBy() {}, 'scrollBy');
        globalThis.focus = markNative(function focus() {}, 'focus');
        globalThis.blur = markNative(function blur() {}, 'blur');
        globalThis.print = markNative(function print() {}, 'print');
        globalThis.open = markNative(function open() { return null; }, 'open');
        globalThis.close = markNative(function close() {}, 'close');
      })(globalThis.__aegisBridge);
    `;

    if (!cachedBootstrapScript) {
      cachedBootstrapScript = new vm.Script(bootstrapCode, { filename: 'aegis-bootstrap.js' });
    }
    cachedBootstrapScript.runInContext(this.context, { timeout: 2000 });
  }

  executeScript(
    code: string,
    source = 'inline',
    kind: ScriptExecutionRecord['kind'] = 'inline',
  ): { ok: boolean; result?: unknown; error?: string } {
    if (this.disposed) return { ok: false, error: 'Sandbox disposed' };
    const startedAt = Date.now();
    const startPerf = performance.now();
    const prevSource = this.currentScriptSource;
    this.currentScriptSource = source;

    try {
      const script = new vm.Script(code, { filename: source });
      const result = script.runInContext(this.context, {
        timeout: this.scriptTimeoutMs,
        breakOnSigint: true,
      });
      const durationMs = Math.round((performance.now() - startPerf) * 100) / 100;
      this.telemetry.scripts.push({
        source,
        kind,
        codeSnippet: code.slice(0, 300),
        codeLength: code.length,
        startedAt,
        durationMs,
      });
      return { ok: true, result };
    } catch (err) {
      const durationMs = Math.round((performance.now() - startPerf) * 100) / 100;
      const msg = err instanceof Error ? err.message : String(err);
      this.telemetry.scripts.push({
        source,
        kind,
        codeSnippet: code.slice(0, 300),
        codeLength: code.length,
        startedAt,
        durationMs,
        error: msg,
      });
      this.telemetry.errors.push(`Script error (${source}): ${msg}`);
      return { ok: false, error: msg };
    } finally {
      this.currentScriptSource = prevSource;
    }
  }

  async evaluate<T = unknown>(expression: string): Promise<T> {
    if (this.disposed) {
      throw new Error('Cannot evaluate on a disposed sandbox');
    }
    const prevSource = this.currentScriptSource;
    this.currentScriptSource = 'evaluate';
    try {
      // Support both expressions like `document.title` and statements/IIFEs
      let script: vm.Script;
      try {
        script = new vm.Script(`(${expression})`, { filename: 'evaluate.js' });
      } catch {
        script = new vm.Script(expression, { filename: 'evaluate.js' });
      }
      const value = script.runInContext(this.context, {
        timeout: this.scriptTimeoutMs,
        breakOnSigint: true,
      });
      if (value && typeof (value as PromiseLike<T>).then === 'function') {
        return await Promise.race([
          value as Promise<T>,
          new Promise<never>((_, reject) => {
            const t = setTimeout(
              () => reject(new Error(`Evaluation promise timed out after ${this.scriptTimeoutMs}ms`)),
              this.scriptTimeoutMs,
            );
            t.unref?.();
          }),
        ]);
      }
      return value as T;
    } finally {
      this.currentScriptSource = prevSource;
    }
  }

  async drainShortTimers(maxWaitMs = 60): Promise<void> {
    if (this.disposed) return;
    // Flush microtasks first
    await Promise.resolve();
    await new Promise<void>((r) => setImmediate(r));

    const deadline = performance.now() + maxWaitMs;
    while (!this.disposed && performance.now() < deadline) {
      let shortestShortDelay: number | null = null;
      for (const timer of this.timers.values()) {
        if (!timer.done && !timer.isInterval && timer.delayMs <= 50) {
          if (shortestShortDelay === null || timer.delayMs < shortestShortDelay) {
            shortestShortDelay = timer.delayMs;
          }
        }
      }
      const hasConnectingWs = Array.from(this.activeSockets).some(
        (ws) => ws.readyState === NodeWebSocket.CONNECTING,
      );
      if (shortestShortDelay === null && !hasConnectingWs) break;
      const targetWait = shortestShortDelay !== null ? Math.max(2, shortestShortDelay + 2) : 10;
      const waitMs = Math.min(targetWait, Math.max(1, deadline - performance.now()));
      await new Promise<void>((r) => setTimeout(r, waitMs));
      await Promise.resolve();
    }
  }

  dispose(): void {
    this.disposed = true;
    this.probeLoggingEnabled = false;
    for (const timer of this.timers.values()) {
      timer.done = true;
      if (timer.isInterval) clearInterval(timer.handle);
      else clearTimeout(timer.handle);
    }
    this.timers.clear();
    for (const ws of this.activeSockets) {
      try {
        ws.terminate();
      } catch {
        // ignore
      }
    }
    this.activeSockets.clear();
    this.windowListeners.clear();
    CANVAS_PROFILE_BY_DOC.delete(this.aegisDoc.document);
  }
}
