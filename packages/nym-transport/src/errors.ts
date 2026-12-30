export class EgressRefused extends Error {
  readonly code = 'EGRESS_REFUSED';
  readonly what: string;
  constructor(what: string, reason: string) {
    super(`egress refused: ${what}: ${reason}`);
    this.name = 'EgressRefused';
    this.what = what;
  }
}

export class ExitIsolationViolation extends EgressRefused {
  readonly reasonKind: 'same-ip' | 'same-subnet24' | 'same-node-id' | 'missing-node-id';
  constructor(reasonKind: 'same-ip' | 'same-subnet24' | 'same-node-id' | 'missing-node-id', detail: string) {
    super('exit-isolation', `${reasonKind}: ${detail}`);
    this.name = 'ExitIsolationViolation';
    this.reasonKind = reasonKind;
  }
}

/** The tunnel is not (or no longer) up. There is no direct fallback. */
export class TunnelNotReady extends Error {
  readonly code = 'TUNNEL_NOT_READY';
  constructor(reason: string) {
    super(`tunnel not ready: ${reason}`);
    this.name = 'TunnelNotReady';
  }
}

export class TunnelSetupFailed extends Error {
  readonly code = 'TUNNEL_SETUP_FAILED';
  constructor(reason: string) {
    super(`tunnel setup failed: ${reason}`);
    this.name = 'TunnelSetupFailed';
  }
}

/** One Nym tunnel per process or page: the wasm module can be initialised once. */
export class ContextBusy extends Error {
  readonly code = 'CONTEXT_BUSY';
  constructor() {
    super('another tunnel context is live in this process; close it first or start a new process or page');
    this.name = 'ContextBusy';
  }
}

export class HttpRequestFailed extends Error {
  readonly code = 'HTTP_REQUEST_FAILED';
  constructor(reason: string) {
    super(`http request failed: ${reason}`);
    this.name = 'HttpRequestFailed';
  }
}

export class HttpResponseError extends Error {
  readonly code = 'HTTP_RESPONSE_ERROR';
  readonly status: number;
  readonly statusText: string;
  readonly bodyPreview?: string;
  constructor(status: number, statusText: string, bodyPreview?: string) {
    super(`HTTP ${status} ${statusText}${bodyPreview ? `: ${bodyPreview.slice(0, 120)}` : ''}`);
    this.name = 'HttpResponseError';
    this.status = status;
    this.statusText = statusText;
    this.bodyPreview = bodyPreview;
  }
}
