import {
  CHUNK_CHARS,
  chunkCount,
  type AdminListResponse,
  type CreatePasteRequest,
  type CreatePasteResponse,
  type LimitsResponse,
  type OpenPasteResponse,
  type PasteMeta,
  type ReadChunkResponse,
} from '../shared/format';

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
  limits: () => call<LimitsResponse>('GET', '/api/limits'),
  meta: (id: string) => call<PasteMeta>('POST', '/api/paste/meta', { id }),
  adminSession: () => call<{ admin: boolean }>('GET', '/api/admin/session'),
  adminLogin: (password: string) => call<{ ok: true }>('POST', '/api/admin/login', { password }),
  adminLogout: () => call<{ ok: true }>('POST', '/api/admin/logout'),
  adminList: () => call<AdminListResponse>('GET', '/api/admin/pastes'),
  adminDelete: (id: string) => call<{ ok: true }>('POST', '/api/admin/delete', { id }),
};

/** Upload a sealed paste, splitting the ciphertext into request-sized chunks. */
export async function uploadPaste(
  req: Omit<CreatePasteRequest, 'chunks' | 'data'> & { ciphertext: string },
  onProgress?: (done: number, total: number) => void,
): Promise<CreatePasteResponse> {
  const { ciphertext, ...rest } = req;
  const chunks = chunkCount(ciphertext.length);
  const part = (i: number) => ciphertext.slice(i * CHUNK_CHARS, (i + 1) * CHUNK_CHARS);
  onProgress?.(0, chunks);
  const created = await call<CreatePasteResponse>('POST', '/api/paste', { ...rest, chunks, data: part(0) });
  onProgress?.(1, chunks);
  for (let i = 1; i < chunks; i++) {
    await call('POST', '/api/paste/chunk', { id: created.id, uploadToken: created.uploadToken, index: i, data: part(i) });
    onProgress?.(i + 1, chunks);
  }
  return created;
}

/** Open a paste and fetch any remaining chunks. Returns the full ciphertext. */
export async function downloadPaste(
  id: string,
  token: string,
  onProgress?: (done: number, total: number) => void,
): Promise<{ iv: string; ciphertext: string; burned: boolean }> {
  const first = await call<OpenPasteResponse>('POST', '/api/paste/open', { id, token });
  const parts = [first.data];
  onProgress?.(1, first.chunks);
  for (let i = 1; i < first.chunks; i++) {
    const r = await call<ReadChunkResponse>('POST', '/api/paste/read', { id, token, index: i });
    parts.push(r.data);
    onProgress?.(i + 1, first.chunks);
  }
  return { iv: first.iv, ciphertext: parts.join(''), burned: first.burned };
}
