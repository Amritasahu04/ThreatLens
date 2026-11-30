export async function api(path, options = {}) {
  const response = await fetch(`/api/v1${path}`, {
    ...options, headers: {'X-ThreatLens-Client':'dashboard', ...(options.body ? {'Content-Type':'application/json'} : {}), ...options.headers}
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(typeof data.detail === 'string' ? data.detail : `Request failed (${response.status}). Check the backend.`);
  }
  return response.json();
}
