// Requests to the webmail API, and what their failures mean.
import { useCallback } from 'react';
import { busy, isBusy, isGatewayError, reached, suspect, unreachable } from './connection';
import { Api, ApiError } from './types';

export function useApi(onUnauthorized: (url: string) => void, onSetupRequired?: (url: string) => void): Api {
  return useCallback(async <T,>(url: string, options?: RequestInit): Promise<T> => {
    // X-Rmail-Webmail marks the request as same-origin (CSRF protection).
    let res: Response;
    try {
      res = await fetch(url, { ...options, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Rmail-Webmail': '1', ...(options?.headers || {}) } });
    } catch (err) {
      if (options?.signal?.aborted) throw err;
      unreachable();
      throw new ApiError('The server can’t be reached.', 0);
    }
    if (isGatewayError(res)) suspect();
    else reached();
    // What was to be changed is for the user to try again.
    if (isBusy(res) && (options?.method ?? 'GET') === 'GET') busy();
    if (res.status === 401 && !url.startsWith('/api/login') && !url.startsWith('/api/session')) onUnauthorized(url);
    if (!res.ok) {
      const text = await res.text();
      // Errors meant for the user come as {"error": "..."}; show just that.
      let message = text || res.statusText;
      let more: Record<string, unknown> | undefined;
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed.error === 'string') { message = parsed.error; more = parsed; }
        else if (parsed && parsed.two_factor === true) message = 'two_factor';
        // The domain started requiring 2FA while the app was open.
        if (res.status === 403 && parsed && parsed.two_factor_setup === true) onSetupRequired?.(url);
      } catch { /* plain text */ }
      throw new ApiError(message, res.status, more);
    }
    if (res.status === 204 || res.status === 201) return undefined as T;
    const type = res.headers.get('content-type') || '';
    return (type.includes('json') ? res.json() : res.text()) as Promise<T>;
  }, [onUnauthorized, onSetupRequired]) as Api;
}

export const folderPath = (folder: string) => `/api/folders/${encodeURIComponent(folder)}`;
export const isAborted = (err: unknown) => err instanceof DOMException && err.name === 'AbortError';
/** Failures shown elsewhere already: nothing went wrong, the offline bar is up, or the sign-in page is. */
export const isShownElsewhere = (err: unknown) => isAborted(err) || (err instanceof ApiError && (err.status === 0 || err.status === 401));
/** The server or a proxy could not answer now: that says nothing about what was asked. */
export const isPassing = (err: unknown) => err instanceof ApiError && (err.status === 0 || (err.status >= 502 && err.status <= 504));
