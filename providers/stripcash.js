// Stripcash Models Database API adapter.
// Endpoint URL and JSON schema must come from your authenticated Stripcash partner docs.
// Do not replace this with a guessed/public website endpoint.
const ALLOWED_FIELDS = new Set([
  'id','username','nickname','displayName','country','countryCode','gender',
  'tags','viewers','viewersCount','thumbnail','preview','avatar','isOnline',
  'status','profileUrl','roomUrl','privacy','isPrivate','private','isHidden','hidden',
  'isAvailable','stream','CDNConfig'
]);

function getPath(obj, path) {
  if (!path) return obj;
  return path.split('.').reduce((v, k) => v == null ? undefined : v[k], obj);
}
function getFirst(obj, keys) {
  for (const key of keys) {
    const v = obj?.[key];
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return null;
}
// Fail closed for common explicit privacy flags. The exact Stripcash privacy
// schema must be reviewed from the partner API response before production.
function passesBasicPrivacyCheck(model) {
  if (!model || typeof model !== 'object') return false;
  if (model.isPrivate === true || model.private === true ||
      model.isHidden === true || model.hidden === true) return false;
  if (model.isAvailable === false) return false;
  const p = model.privacy;
  if (p && typeof p === 'object') {
    if (p.isPrivate === true || p.private === true ||
        p.isHidden === true || p.hidden === true ||
        p.public === false || p.isPublic === false) return false;
  }
  return true;
}
function normalizeModel(m) {
  // Return only fields useful for a public listing; never expose bearer tokens
  // or raw private account metadata to browser clients.
  const out = {
    provider: 'stripcash',
    id: getFirst(m, ['id','modelId','userId','username']),
    username: getFirst(m, ['username','nickname','displayName','name']),
    country: getFirst(m, ['country','countryName','countryCode']),
    gender: getFirst(m, ['gender']),
    tags: getFirst(m, ['tags','tagList']) || [],
    viewers: getFirst(m, ['viewers','viewersCount','viewerCount']),
    thumbnail: getFirst(m, ['thumbnail','preview','snapshot','image']),
    isOnline: getFirst(m, ['isOnline','online','status']) ?? true,
    profileUrl: getFirst(m, ['profileUrl','url']),
    // Playback is intentionally not synthesized from undocumented stream data.
    playerMode: 'stripcash-authorized-player-required'
  };
  for (const k of Object.keys(out)) if (out[k] === null) delete out[k];
  return out;
}

async function fetchStripcashModels() {
  const url = process.env.STRIPCASH_MODELS_URL;
  const token = process.env.STRIPCASH_BEARER_TOKEN;
  if (!url || !token) {
    const e = new Error('Missing STRIPCASH_MODELS_URL or STRIPCASH_BEARER_TOKEN');
    e.status = 503;
    throw e;
  }
  const response = await fetch(url, {
    method: 'GET',
    headers: {
      'Authorization': `Bearer ${token}`,
      'Accept': 'application/json'
    },
    signal: AbortSignal.timeout(20000)
  });
  if (!response.ok) {
    const body = (await response.text()).slice(0, 500);
    const e = new Error(`Stripcash API returned HTTP ${response.status}: ${body}`);
    e.status = 502;
    throw e;
  }
  const payload = await response.json();
  const path = process.env.STRIPCASH_MODELS_ARRAY_PATH || 'models';
  let models = getPath(payload, path);
  if (!Array.isArray(models) && Array.isArray(payload)) models = payload;
  if (!Array.isArray(models)) {
    const e = new Error(`Could not find a models array at "${path}". Check the actual partner API response and set STRIPCASH_MODELS_ARRAY_PATH.`);
    e.status = 502;
    throw e;
  }
  // Store provider response only on server. Apply documented privacy checks before public exposure.
  const visible = models.filter(passesBasicPrivacyCheck).map(normalizeModel);
  return {
    count: visible.length,
    models: visible,
    fetchedAt: new Date().toISOString(),
    provider: 'stripcash'
  };
}
module.exports = { fetchStripcashModels };
