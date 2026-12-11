const crypto = require('crypto');
const { Redis } = require('@upstash/redis');

const redisUrl =
  process.env.UPSTASH_REDIS_REST_URL ||
  process.env.KV_REST_API_URL;

const redisToken =
  process.env.UPSTASH_REDIS_REST_TOKEN ||
  process.env.KV_REST_API_TOKEN;

const redis =
  redisUrl && redisToken
    ? new Redis({
        url: redisUrl,
        token: redisToken
      })
    : null;

function sessionKey(sessionId) {
  return `sodam_meet:session:${sessionId}`;
}

function generateSessionId() {
  return crypto.randomBytes(4).toString('base64url').replace(/[^a-zA-Z0-9]/g, '').slice(0, 6) ||
    Math.random().toString(36).slice(2, 8);
}

function sanitizeSessionId(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9_-]/g, '');
  return cleaned.length >= 4 && cleaned.length <= 24 ? cleaned : '';
}

function defaultState(sessionId = '') {
  return {
    sessionId,
    revision: 1,
    interval: 30,
    running: false,
    endsAt: null,
    tableCount: 2,
    seatCounts: [4, 4],
    participants: [],
    groups: []
  };
}

function normalizeSeatCounts(tableCount, rawSeats) {
  const count = Math.max(1, Math.min(30, Number(tableCount) || 1));
  const list = Array.isArray(rawSeats) ? rawSeats : [];
  const normalized = [];
  for (let i = 0; i < count; i++) {
    const n = Number(list[i]);
    normalized.push(Number.isInteger(n) && n >= 1 && n <= 50 ? n : 4);
  }
  return normalized;
}

function getSecret() {
  return (
    process.env.ADMIN_TOKEN_SECRET ||
    crypto
      .createHash('sha256')
      .update(process.env.ADMIN_PASSWORD || 'change-me')
      .digest('hex')
  );
}

function signToken() {
  const exp = Date.now() + 1000 * 60 * 60 * 12; // 12시간 유효
  const payload = Buffer.from(JSON.stringify({ role: 'admin', exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', getSecret()).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(authHeader) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return false;
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  const expected = crypto.createHmac('sha256', getSecret()).update(payload).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;

  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.role === 'admin' && typeof data.exp === 'number' && data.exp > Date.now();
  } catch {
    return false;
  }
}

async function loadState(sessionId) {
  if (!redis) {
    throw new Error('Upstash Redis 환경변수가 설정되지 않았습니다.');
  }
  const cleanId = sanitizeSessionId(sessionId);
  if (!cleanId) {
    return null;
  }

  const saved = await redis.get(sessionKey(cleanId));
  const base = defaultState(cleanId);
  if (!saved || typeof saved !== 'object') return null;

  const tableCount = Math.max(1, Math.min(30, Number(saved.tableCount) || base.tableCount));
  const seatCounts = normalizeSeatCounts(tableCount, saved.seatCounts);

  return {
    ...base,
    ...saved,
    sessionId: cleanId,
    tableCount,
    seatCounts,
    participants: Array.isArray(saved.participants) ? saved.participants : [],
    groups: Array.isArray(saved.groups) ? saved.groups : []
  };
}

async function saveState(sessionId, next) {
  const cleanId = sanitizeSessionId(sessionId);
  const updated = {
    ...next,
    sessionId: cleanId,
    revision: (Number(next.revision) || 0) + 1
  };
  await redis.set(sessionKey(cleanId), updated);
  return updated;
}

function shuffleArray(arr) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

function buildSeating(participants, tableCount, seatCounts) {
  const shuffled = shuffleArray(participants);
  const seats = normalizeSeatCounts(tableCount, seatCounts);
  const groups = [];
  let cursor = 0;

  for (let i = 0; i < seats.length; i++) {
    const capacity = seats[i];
    const members = shuffled.slice(cursor, cursor + capacity);
    cursor += capacity;
    groups.push({
      name: `${i + 1}번 테이블`,
      capacity,
      members
    });
  }

  if (cursor < shuffled.length && groups.length > 0) {
    groups[groups.length - 1].members.push(...shuffled.slice(cursor));
  }

  return groups;
}

function normalizeCustomGroups(rawGroups, participants, tableCount, seatCounts) {
  if (!Array.isArray(rawGroups) || rawGroups.length === 0) return null;

  const validNames = new Set(participants);
  const count = Math.max(1, Math.min(30, Number(tableCount) || rawGroups.length));
  const seats = normalizeSeatCounts(count, seatCounts);
  const seen = new Set();

  const groups = [];
  for (let i = 0; i < count; i++) {
    const src = rawGroups[i] || {};
    const capacity = seats[i];
    const rawMembers = Array.isArray(src.members) ? src.members : [];
    const members = [];

    for (const name of rawMembers) {
      if (typeof name === 'string' && validNames.has(name) && !seen.has(name) && members.length < capacity) {
        seen.add(name);
        members.push(name);
      }
    }

    groups.push({
      name: typeof src.name === 'string' && src.name.trim() ? src.name.trim() : `${i + 1}번 테이블`,
      capacity,
      members
    });
  }

  const leftovers = participants.filter(p => !seen.has(p));
  let idx = 0;
  for (const g of groups) {
    while (g.members.length < g.capacity && idx < leftovers.length) {
      g.members.push(leftovers[idx++]);
    }
  }
  if (idx < leftovers.length && groups.length > 0) {
    groups[groups.length - 1].members.push(...leftovers.slice(idx));
  }

  return groups;
}

function parseBody(req) {
  if (!req.body) return {};
  if (typeof req.body === 'string') {
    try {
      return JSON.parse(req.body);
    } catch {
      return {};
    }
  }
  return req.body;
}

function getRoute(req) {
  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname;
  if (pathname === '/api/state') return '/state';
  return pathname.replace(/^\/api/, '') || '/state';
}

function getSessionId(req, body) {
  const url = new URL(req.url, 'http://localhost');
  return sanitizeSessionId(
    url.searchParams.get('s') ||
    req.headers['x-session-id'] ||
    body?.sessionId ||
    ''
  );
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  const route = getRoute(req);

  try {
    if (req.method === 'GET' && route === '/state') {
      const sessionId = getSessionId(req, {});
      if (!sessionId) {
        return res.status(404).json({ error: '유효한 모임 세션 코드가 필요합니다.', missingSession: true });
      }
      const state = await loadState(sessionId);
      if (!state) {
        return res.status(404).json({ error: '존재하지 않거나 종료된 모임 세션입니다.', missingSession: true });
      }
      return res.status(200).json(state);
    }

    if (req.method === 'POST' && route === '/login') {
      const adminPassword = process.env.ADMIN_PASSWORD;
      if (!adminPassword) {
        return res.status(500).json({ error: '서버에 ADMIN_PASSWORD 환경변수가 설정되지 않았습니다.' });
      }
      const { password } = parseBody(req);
      if (typeof password !== 'string' || password !== adminPassword) {
        return res.status(401).json({ error: '비밀번호가 올바르지 않습니다.' });
      }
      return res.status(200).json({ token: signToken() });
    }

    if (req.method === 'POST') {
      if (!verifyToken(req.headers.authorization)) {
        return res.status(401).json({ error: '운영자 인증이 필요합니다. 다시 로그인해 주세요.' });
      }

      const body = parseBody(req);

      if (route === '/session/new') {
        const prevSessionId = getSessionId(req, body);
        const prevState = prevSessionId ? await loadState(prevSessionId) : null;
        let newId = generateSessionId();
        while (await redis.get(sessionKey(newId))) {
          newId = generateSessionId();
        }

        const base = defaultState(newId);
        const freshState = {
          ...base,
          interval: prevState?.interval || base.interval,
          tableCount: prevState?.tableCount || base.tableCount,
          seatCounts: prevState?.seatCounts || base.seatCounts,
          running: false,
          endsAt: null,
          participants: [],
          groups: []
        };

        const saved = await saveState(newId, freshState);
        return res.status(200).json(saved);
      }

      const sessionId = getSessionId(req, body);
      if (!sessionId) {
        return res.status(400).json({ error: '먼저 새 모임 QR을 생성해 주세요.' });
      }

      const current = await loadState(sessionId);
      if (!current) {
        return res.status(404).json({ error: '해당 모임 세션을 찾을 수 없습니다.' });
      }

      if (route === '/tables') {
        const tableCount = Number(body.tableCount);
        if (!Number.isInteger(tableCount) || tableCount < 1 || tableCount > 30) {
          return res.status(400).json({ error: '테이블 수는 1~30 사이 정수로 입력해 주세요.' });
        }
        const seatCounts = normalizeSeatCounts(tableCount, body.seatCounts ?? current.seatCounts);
        const updated = await saveState(sessionId, {
          ...current,
          tableCount,
          seatCounts
        });
        return res.status(200).json(updated);
      }

      if (route === '/interval') {
        const interval = Number(body.interval);
        if (!Number.isInteger(interval) || interval < 1 || interval > 600) {
          return res.status(400).json({ error: '시간은 1~600분 사이로 입력해 주세요.' });
        }
        const updated = await saveState(sessionId, {
          ...current,
          interval
        });
        return res.status(200).json(updated);
      }

      if (route === '/start') {
        const minutes = Number(body.interval) || current.interval || 30;
        const updated = await saveState(sessionId, {
          ...current,
          interval: minutes,
          running: true,
          endsAt: Date.now() + minutes * 60 * 1000
        });
        return res.status(200).json(updated);
      }

      if (route === '/stop') {
        const updated = await saveState(sessionId, {
          ...current,
          running: false,
          endsAt: null
        });
        return res.status(200).json(updated);
      }

      if (route === '/participant/add') {
        const name = String(body.name || '').trim();
        if (!name) {
          return res.status(400).json({ error: '참석자 이름을 입력해 주세요.' });
        }
        const updated = await saveState(sessionId, {
          ...current,
          participants: [...current.participants, name]
        });
        return res.status(200).json(updated);
      }

      if (route === '/participant/remove') {
        const idx = Number(body.index);
        if (!Number.isInteger(idx) || idx < 0 || idx >= current.participants.length) {
          return res.status(400).json({ error: '삭제할 참석자를 찾을 수 없습니다.' });
        }
        const nextParticipants = current.participants.filter((_, i) => i !== idx);
        const updated = await saveState(sessionId, {
          ...current,
          participants: nextParticipants
        });
        return res.status(200).json(updated);
      }

      if (route === '/participants/clear') {
        const updated = await saveState(sessionId, {
          ...current,
          participants: [],
          groups: []
        });
        return res.status(200).json(updated);
      }

      if (route === '/shuffle') {
        if (!current.participants.length) {
          return res.status(400).json({ error: '먼저 참석자를 추가해 주세요.' });
        }
        const groups =
          normalizeCustomGroups(
            body.groups,
            current.participants,
            current.tableCount,
            current.seatCounts
          ) ||
          buildSeating(
            current.participants,
            current.tableCount,
            current.seatCounts
          );
        const updated = await saveState(sessionId, {
          ...current,
          groups
        });
        return res.status(200).json(updated);
      }

      return res.status(404).json({ error: '알 수 없는 요청 경로입니다.' });
    }

    return res.status(405).json({ error: '허용되지 않은 메서드입니다.' });
  } catch (err) {
    return res.status(500).json({ error: err.message || '서버 오류가 발생했습니다.' });
  }
};
