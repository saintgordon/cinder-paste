import type { AdminListResponse, CreatePasteRequest, CreatePasteResponse, OpenPasteResponse, PasteMeta } from '../shared/format';

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers: body === undefined ? {} : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
    });
  } catch {
    throw new ApiError(0, 'Could not reach Cinder. Check your connection and try again.');
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) throw new ApiError(res.status, data.error ?? 'Something went wrong.');
  return data as T;
}

export const api = {
  create: (req: CreatePasteRequest) => call<CreatePasteResponse>('POST', '/api/paste', req),
  meta: (id: string) => call<PasteMeta>('GET', `/api/paste/${encodeURIComponent(id)}/meta`),
  open: (id: string, token: string) => call<OpenPasteResponse>('POST', `/api/paste/${encodeURIComponent(id)}/open`, { token }),
  adminSession: () => call<{ admin: boolean }>('GET', '/api/admin/session'),
  adminLogin: (password: string) => call<{ ok: true }>('POST', '/api/admin/login', { password }),
  adminLogout: () => call<{ ok: true }>('POST', '/api/admin/logout'),
  adminList: () => call<AdminListResponse>('GET', '/api/admin/pastes'),
  adminDelete: (id: string) => call<{ ok: true }>('DELETE', `/api/admin/pastes/${encodeURIComponent(id)}`),
};
