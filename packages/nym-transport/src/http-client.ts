import { EgressRefused, HttpRequestFailed, HttpResponseError, TunnelNotReady } from './errors.ts';
import type { HttpClient, HttpRequestOptions } from './types.ts';

type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export interface MixHttpClientOptions {
  fetchFn: FetchLike;
  timeoutMs?: number;
  /** Extra attempts for GET. POST is never retried: a mixnet request cannot be cancelled once sent. */
  getRetries?: number;
}

/** Fail-closed HTTP client layered over a Deadrop Nym TunnelContext. */
export class MixHttpClient implements HttpClient {
  readonly #fetch: FetchLike;
  readonly #timeoutMs: number;
  readonly #getRetries: number;
  constructor(o: MixHttpClientOptions) {
    this.#fetch = o.fetchFn;
    this.#timeoutMs = o.timeoutMs ?? 60_000;
    this.#getRetries = o.getRetries ?? 1;
  }
  get<T>(url: string, options?: HttpRequestOptions): Promise<T> {
    return this.#request<T>(url, { method: 'GET' }, options, 'json', this.#getRetries);
  }
  post<T>(url: string, body: unknown, options?: HttpRequestOptions): Promise<T> {
    return this.#request<T>(url, { method: 'POST', body: JSON.stringify(body) }, options, 'json', 0);
  }
  getBinary(url: string, options?: HttpRequestOptions): Promise<Uint8Array> {
    return this.#request<Uint8Array>(url, { method: 'GET' }, options, 'binary', this.#getRetries);
  }

  async #request<T>(
    url: string,
    init: RequestInit,
    options: HttpRequestOptions | undefined,
    parseAs: 'json' | 'binary',
    retries: number,
  ): Promise<T> {
    const timeout = options?.timeout ?? this.#timeoutMs;
    const headers = { 'Content-Type': 'application/json', ...(options?.headers ?? {}) };
    let last: unknown;
    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        const signal = options?.signal
          ? AbortSignal.any([options.signal, AbortSignal.timeout(timeout)])
          : AbortSignal.timeout(timeout);
        const res = await this.#fetch(url, { ...init, headers, signal });
        if (!res.ok) {
          throw new HttpResponseError(
            res.status,
            res.statusText,
            await res.text().then((t) => t.slice(0, 500)).catch(() => undefined),
          );
        }
        return (parseAs === 'binary' ? new Uint8Array(await res.arrayBuffer()) : await res.json()) as T;
      } catch (e) {
        if (e instanceof HttpResponseError || e instanceof EgressRefused || e instanceof TunnelNotReady) throw e;
        last = e;
        if (options?.signal?.aborted) break;
      }
    }
    throw new HttpRequestFailed(String((last as Error | undefined)?.message ?? last));
  }
}
