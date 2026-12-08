// Stripcash Models Database API adapter.
// Endpoint URL and JSON schema must come from your authenticated Stripcash partner docs.
// Do not replace this with a guessed/public website endpoint.
const ALLOWED_FIELDS = new Set([
  'id','username','nickname','displayName','country','countryCode','gender',
  'tags','viewers','viewersCount','thumbnail','preview','avatar','image_url','imageUrl','image_url_360x270','previewUrl','snapshot','snapshotUrl','thumbnailUrl','avatarUrl','isOnline',
  'status','profileUrl','roomUrl','privacy','isPrivate','private','isHidden','hidden',
  'isAvailable','stream','CDNConfig'
]);

function getPath(obj, path) {
  if (!path) return obj;
  return path.split('.').reduce((v, k) => v == null ? undefined : v[k], obj);
}
function findModels(payload, path) {
  const explicit = getPath(payload, path);
  if (Array.isArray(explicit)) return explicit;
  if (Array.isArray(payload)) return payload;
  for (const candidate of [payload?.models,payload?.data?.models,payload?.data?.items,payload?.items,payload?.results,payload?.data?.results,payload?.data]) if (Array.isArray(candidate)) return candidate;
  return null;
}
function getFirst(obj, keys) {
  for (const key of keys) {
    const v = obj?.[key];
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return null;
}
function safeProviderUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const u = new URL(value.trim());
    if (u.protocol !== 'https:' || !['stripchat.com','www.stripchat.com','stripcash.com','www.stripcash.com','api.stripcash.com'].includes(u.hostname)) return null;
    return u.toString();
  } catch { return null; }
}
// Fail closed for common explicit privacy flags. The exact Stripcash privacy
// schema must be reviewed from the partner API response before production.
function passesBasicPrivacyCheck(model) {
  if (!model || typeof model !== 'object') return false;
  if (model.isPrivate === true || model.private === true ||
      model.isHidden === true || model.hidden === true) return false;
  if (model.isAvailable === false || model.is_online === false || model.online === false) return false;
  const status = String(model.status || model.chatStatus || model.chat_status || '').toLowerCase();
  if (['offline','private','hidden','unavailable','blocked'].includes(status)) return false;
  const p = model.privacy;
  if (p && typeof p === 'object') {
    if (p.isPrivate === true || p.private === true ||
        p.isHidden === true || p.hidden === true ||
        p.public === false || p.isPublic === false) return false;
  }
  return true;
}

function safeImageUrl(value) {
  const raw = typeof value === 'string' ? value : (value && typeof value === 'object' ? (value.url || value.src || value.image || value.href) : '');
  if (!raw) return null;
  try { const u = new URL(String(raw).trim().replace(/^\/\//, 'https://')); if (u.protocol !== 'https:' && u.protocol !== 'http:') return null; if (u.protocol === 'http:') u.protocol = 'https:'; if (!u.hostname.includes('.') || ['localhost','127.0.0.1'].includes(u.hostname)) return null; return u.toString(); } catch { return null; }
}
function firstImage(m) {
  const candidates = [m.thumbnail,m.thumbnailUrl,m.thumbnail_url,m.image_url_360x270,m.image_url_240x180,m.image_url,m.imageUrl,m.preview,m.previewUrl,m.preview_url,m.snapshot,m.snapshotUrl,m.snapshot_url,m.avatar,m.avatarUrl,m.avatar_url,m.profileImage,m.profile_image,m.profile_image_url,m.cover,m.coverUrl,m.images?.thumbnail,m.images?.preview,m.images?.medium,m.images?.small,m.image?.url,m.image?.src];
  for (const candidate of candidates) { const url = safeImageUrl(candidate); if (url) return url; }
  return null;
}

function normalizeModel(m) {
  // Return only fields useful for a public listing; never expose bearer tokens
  // or raw private account metadata to browser clients.
  const out = {
    provider: 'stripcash',
    id: getFirst(m, ['id','modelId','userId','username']),
    username: getFirst(m, ['username','nickname','displayName','name']),
    displayName: getFirst(m, ['displayName','display_name','nickname','username','name']),
    age: Number(getFirst(m, ['age','years'])) >= 18 ? Number(getFirst(m, ['age','years'])) : null,
    country: getFirst(m, ['country','countryName','countryCode']),
    gender: getFirst(m, ['gender']),
    tags: getFirst(m, ['tags','tagList']) || [],
    viewers: getFirst(m, ['viewers','viewersCount','viewerCount']),
    thumbnail: firstImage(m),
    city: getFirst(m, ['city','location','hometown']),
    chatStatus: String(getFirst(m, ['chatStatus','chat_status','status']) || 'public'),
    hd: getFirst(m, ['hd','isHD','isHd']) === true,
    isOnline: getFirst(m, ['isOnline','is_online','online','status']) ?? true,
    profileUrl: safeProviderUrl(getFirst(m, ['profileUrl','profile_url','url','link'])),
    roomUrl: safeProviderUrl(getFirst(m, ['roomUrl','room_url','chatUrl','chat_url','profileUrl','profile_url','url','link'])),
    // Playback is intentionally not synthesized from undocumented stream data.
    playerMode: 'stripcash-authorized-player-required'
  };
  for (const k of Object.keys(out)) if (out[k] === null) delete out[k];
  return out;
}

async function fetchStripcashModels(config = {}) {
  const url = String(config.url || process.env.STRIPCASH_MODELS_URL || '').trim();
  const token = config.token || process.env.STRIPCASH_BEARER_TOKEN || '';
  if (!url) { const e = new Error('Missing authorized Stripchat / Stripcash API URL'); e.status = 503; throw e; }
  let parsed;
  try { parsed = new URL(url); } catch { throw new Error('Provider API URL is invalid.'); }
  if (parsed.protocol !== 'https:' || !['stripchat.com','www.stripchat.com','stripcash.com','www.stripcash.com','api.stripcash.com'].includes(parsed.hostname)) throw new Error('Provider API must use an approved HTTPS Stripchat / Stripcash host.');
  const headers = { 'Accept': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const response = await fetch(parsed.toString(), { method: 'GET', headers, signal: AbortSignal.timeout(20000) });
  if (!response.ok) {
    const body = (await response.text()).slice(0, 300);
    const e = new Error(`Provider API returned HTTP ${response.status}: ${body}`); e.status = 502; throw e;
  }
  const payload = await response.json();
  const path = config.arrayPath || process.env.STRIPCASH_MODELS_ARRAY_PATH || 'models';
  const models = findModels(payload, path);
  if (!models) throw new Error(`Could not find a models array at "${path}". Check the provider's actual JSON response.`);
  const visible = models.filter(passesBasicPrivacyCheck).map(normalizeModel).filter(m => m.username || m.id);
  return { provider:'stripcash', status:'connected', count:visible.length, rawCount:models.length, models:visible.slice(0,50), fetchedAt:new Date().toISOString() };
}
module.exports = { fetchStripcashModels };
