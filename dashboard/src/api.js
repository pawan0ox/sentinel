export async function api(path, opts = {}, credential = '') {
  const headers = new Headers(opts.headers)
  if (credential) headers.set('Authorization', 'Bearer ' + credential)
  const res = await fetch(`/api${path}`, { ...opts, headers, cache: 'no-store' })
  const body = await res.json().catch(() => ({}))
  if (!res.ok) {
    const failure = new Error(typeof body.detail === 'string' ? body.detail : res.statusText)
    failure.status = res.status
    throw failure
  }
  return body
}
