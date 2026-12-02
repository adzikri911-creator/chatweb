require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const ejs = require('ejs');
const path = require('path');
const { createClient } = require('@libsql/client');

const app = express();
const PORT = process.env.SERVER_PORT || process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'apexchat-liquid-glass-secret-2026';

const TURSO_DATABASE_URL = process.env.TURSO_DATABASE_URL || 'libsql://dbplayer-alzzhosting.aws-ap-southeast-1.turso.io';
const TURSO_AUTH_TOKEN = process.env.TURSO_AUTH_TOKEN || 'eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJhIjoicnciLCJpYXQiOjE3OTYyMTQ5MzgsImlkIjoiMDFhMjM2YzAtMTYwMS03NDg5LWIxNTgtNGQ5ODkxMzA3NWY2Iiwia2lkIjoiZkdZRVE1NVlZWUhYN25TUDVhZUdmMlVfN3ZVY2JiZFJaWVVxYU5rQXpDOCIsInJpZCI6ImZjMDljZTYwLTQ4ZWYtNDY1Ny1iZWY2LWYzNGEzZTU2Yzg4OSJ9.QffxrWoGi_o3R3q3qBKXRSP41uEbzNhZLGfPxSDGC6dfvq6p-tpeiDh1mRDnox71UJyhQsfKfyVfURVMWqA9AA';

const client = createClient({
  url: TURSO_DATABASE_URL,
  authToken: TURSO_AUTH_TOKEN
});

async function runAsync(sql, params = []) {
  const res = await client.execute({ sql, args: params });
  return {
    lastID: Number(res.lastInsertRowid ?? 0),
    changes: Number(res.rowsAffected ?? 0)
  };
}

async function getAsync(sql, params = []) {
  const res = await client.execute({ sql, args: params });
  if (!res.rows || res.rows.length === 0) return null;
  return { ...res.rows[0] };
}

async function allAsync(sql, params = []) {
  const res = await client.execute({ sql, args: params });
  return (res.rows || []).map((r) => ({ ...r }));
}

// ─── Persistent Session Store di Turso ──────────────────────────────────────
class TursoSessionStore extends session.Store {
  constructor() {
    super();
  }

  async get(sid, callback) {
    try {
      await initDatabase();
      const row = await getAsync('SELECT sess, expires FROM chat_sessions WHERE sid = ?', [sid]);
      if (!row) return callback(null, null);
      if (Number(row.expires || 0) < Date.now()) {
        await runAsync('DELETE FROM chat_sessions WHERE sid = ?', [sid]);
        return callback(null, null);
      }
      return callback(null, JSON.parse(row.sess));
    } catch (err) {
      return callback(err);
    }
  }

  async set(sid, sess, callback = () => {}) {
    try {
      await initDatabase();
      const maxAge = sess?.cookie?.maxAge || 30 * 24 * 60 * 60 * 1000;
      const expires = Date.now() + Number(maxAge);
      await runAsync(
        `INSERT INTO chat_sessions (sid, sess, expires) VALUES (?, ?, ?)
         ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expires = excluded.expires`,
        [sid, JSON.stringify(sess), expires]
      );
      return callback(null);
    } catch (err) {
      return callback(err);
    }
  }

  async destroy(sid, callback = () => {}) {
    try {
      await initDatabase();
      await runAsync('DELETE FROM chat_sessions WHERE sid = ?', [sid]);
      return callback(null);
    } catch (err) {
      return callback(err);
    }
  }
}

let dbInitialized = false;
async function initDatabase() {
  if (dbInitialized) return;

  await client.execute(`
    CREATE TABLE IF NOT EXISTS chat_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      auth_token TEXT,
      last_seen INTEGER DEFAULT 0,
      typing_to TEXT DEFAULT '',
      typing_at INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // Tambahan kolom aman bila tabel lama sudah ada
  try { await client.execute(`ALTER TABLE chat_users ADD COLUMN auth_token TEXT`); } catch {}
  try { await client.execute(`ALTER TABLE chat_users ADD COLUMN typing_to TEXT DEFAULT ''`); } catch {}
  try { await client.execute(`ALTER TABLE chat_users ADD COLUMN typing_at INTEGER DEFAULT 0`); } catch {}

  await client.execute(`
    CREATE TABLE IF NOT EXISTS chat_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id INTEGER NOT NULL,
      receiver_id INTEGER NOT NULL,
      content TEXT NOT NULL,
      is_read INTEGER DEFAULT 0,
      created_at INTEGER NOT NULL
    )
  `);

  await client.execute(`
    CREATE TABLE IF NOT EXISTS chat_sessions (
      sid TEXT PRIMARY KEY,
      sess TEXT NOT NULL,
      expires INTEGER NOT NULL
    )
  `);

  await client.execute(`
    CREATE INDEX IF NOT EXISTS idx_chat_pair ON chat_messages (sender_id, receiver_id, id)
  `);

  dbInitialized = true;
}

function isUserOnline(lastSeen) {
  return Date.now() - Number(lastSeen || 0) < 35000;
}

function isUserTypingTo(userRow, targetUsername) {
  if (!userRow || !targetUsername) return false;
  return (
    String(userRow.typing_to || '').toLowerCase() === String(targetUsername).toLowerCase() &&
    Date.now() - Number(userRow.typing_at || 0) < 4000
  );
}

// ─── Middleware ──────────────────────────────────────────────────────────────
app.set('trust proxy', 1);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const persistentCookie = {
  httpOnly: true,
  sameSite: 'lax',
  secure: process.env.NODE_ENV === 'production',
  maxAge: 30 * 24 * 60 * 60 * 1000
};

app.use(
  session({
    store: new TursoSessionStore(),
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: persistentCookie
  })
);

app.engine('ejs', ejs.__express);
app.set('view engine', 'ejs');
app.set('views', [
  path.join(__dirname, 'views'),
  path.join(process.cwd(), 'views')
]);

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const map = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      map[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return map;
}

async function setLoginPersistence(req, res, userId) {
  const token = crypto.randomBytes(24).toString('hex');
  await runAsync('UPDATE chat_users SET auth_token = ?, last_seen = ? WHERE id = ?', [
    token,
    Date.now(),
    userId
  ]);
  req.session.chatUserId = userId;
  res.cookie('apexchat_uid', String(userId), {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 30 * 24 * 60 * 60 * 1000,
    path: '/'
  });
  res.cookie('apexchat_tok', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 30 * 24 * 60 * 60 * 1000,
    path: '/'
  });
}

app.use(async (req, res, next) => {
  try {
    await initDatabase();
    req.currentUser = null;

    let user = null;
    if (req.session && req.session.chatUserId) {
      user = await getAsync(
        'SELECT id, username, auth_token, last_seen, typing_to, typing_at FROM chat_users WHERE id = ?',
        [req.session.chatUserId]
      );
    }

    // Fallback pemulihan sesi otomatis lewat cookie token tersimpan di Turso
    if (!user) {
      const cookies = parseCookies(req);
      const uid = parseInt(cookies.apexchat_uid || '0', 10);
      const tok = cookies.apexchat_tok || '';
      if (uid > 0 && tok) {
        const candidate = await getAsync(
          'SELECT id, username, auth_token, last_seen, typing_to, typing_at FROM chat_users WHERE id = ? AND auth_token = ?',
          [uid, tok]
        );
        if (candidate) {
          user = candidate;
          req.session.chatUserId = candidate.id;
        }
      }
    }

    if (user) {
      req.currentUser = user;
      const now = Date.now();
      if (now - Number(user.last_seen || 0) > 12000) {
        await runAsync('UPDATE chat_users SET last_seen = ? WHERE id = ?', [now, user.id]);
        user.last_seen = now;
      }
    }

    next();
  } catch (err) {
    console.error('Middleware error:', err);
    res.status(500).send('Server Error: ' + err.message);
  }
});

function requireAuthApi(req, res, next) {
  if (!req.currentUser) {
    return res.status(401).json({ ok: false, error: 'Silakan login terlebih dahulu' });
  }
  next();
}

// ─── Pages & Auth Routes ─────────────────────────────────────────────────────
app.get('/', (req, res) => {
  res.render(
    'index',
    {
      user: req.currentUser,
      error: req.query.error || null,
      success: req.query.success || null
    },
    (err, html) => {
      if (err) {
        console.error('Render error:', err);
        return res.status(500).send('Render Error: ' + err.message);
      }
      res.send(html);
    }
  );
});

app.post('/auth/register', async (req, res) => {
  try {
    const username = (req.body.username || '').trim().toLowerCase();
    const password = req.body.password || '';

    if (!/^[a-z0-9_]{3,20}$/.test(username)) {
      return res.redirect('/?error=' + encodeURIComponent('Username harus 3-20 karakter (huruf kecil, angka, atau _)'));
    }
    if (password.length < 4) {
      return res.redirect('/?error=' + encodeURIComponent('Password minimal 4 karakter'));
    }

    const existing = await getAsync('SELECT id FROM chat_users WHERE username = ?', [username]);
    if (existing) {
      return res.redirect('/?error=' + encodeURIComponent('Username sudah dipakai orang lain'));
    }

    const hash = await bcrypt.hash(password, 10);
    const inserted = await runAsync(
      'INSERT INTO chat_users (username, password_hash, last_seen) VALUES (?, ?, ?)',
      [username, hash, Date.now()]
    );

    await setLoginPersistence(req, res, inserted.lastID);
    return res.redirect('/');
  } catch (err) {
    return res.redirect('/?error=' + encodeURIComponent('Gagal mendaftar: ' + err.message));
  }
});

app.post('/auth/login', async (req, res) => {
  try {
    const username = (req.body.username || '').trim().toLowerCase();
    const password = req.body.password || '';

    const user = await getAsync('SELECT * FROM chat_users WHERE username = ?', [username]);
    if (!user) {
      return res.redirect('/?error=' + encodeURIComponent('Username tidak ditemukan'));
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.redirect('/?error=' + encodeURIComponent('Password salah'));
    }

    await setLoginPersistence(req, res, user.id);
    return res.redirect('/');
  } catch (err) {
    return res.redirect('/?error=' + encodeURIComponent('Gagal login: ' + err.message));
  }
});

app.post('/auth/logout', async (req, res) => {
  if (req.currentUser) {
    await runAsync('UPDATE chat_users SET auth_token = NULL, typing_to = "", typing_at = 0 WHERE id = ?', [
      req.currentUser.id
    ]);
  }
  res.clearCookie('apexchat_uid', { path: '/' });
  res.clearCookie('apexchat_tok', { path: '/' });
  req.session.destroy(() => {
    res.redirect('/');
  });
});

// ─── Chat API Routes ─────────────────────────────────────────────────────────
app.post('/api/presence/ping', requireAuthApi, async (req, res) => {
  try {
    const typingTo = (req.body?.typing_to || '').toString().trim().toLowerCase();
    const isTyping = Boolean(req.body?.is_typing);
    const now = Date.now();

    if (isTyping && typingTo) {
      await runAsync('UPDATE chat_users SET last_seen = ?, typing_to = ?, typing_at = ? WHERE id = ?', [
        now,
        typingTo,
        now,
        req.currentUser.id
      ]);
    } else {
      await runAsync('UPDATE chat_users SET last_seen = ?, typing_to = "", typing_at = 0 WHERE id = ?', [
        now,
        req.currentUser.id
      ]);
    }

    res.json({ ok: true, now });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/api/users/search', requireAuthApi, async (req, res) => {
  try {
    const q = (req.query.q || '').trim().toLowerCase();
    if (!q) {
      const recentUsers = await allAsync(
        'SELECT id, username, last_seen FROM chat_users WHERE id != ? ORDER BY last_seen DESC LIMIT 15',
        [req.currentUser.id]
      );
      return res.json({ ok: true, users: recentUsers });
    }

    const users = await allAsync(
      'SELECT id, username, last_seen FROM chat_users WHERE id != ? AND username LIKE ? ORDER BY username ASC LIMIT 20',
      [req.currentUser.id, `%${q}%`]
    );
    res.json({ ok: true, users });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/api/conversations', requireAuthApi, async (req, res) => {
  try {
    const meId = req.currentUser.id;
    const myUsername = req.currentUser.username;

    const rows = await allAsync(
      `
      SELECT
        u.id AS partner_id,
        u.username AS partner_username,
        u.last_seen AS partner_last_seen,
        u.typing_to AS partner_typing_to,
        u.typing_at AS partner_typing_at,
        m.content AS last_message,
        m.created_at AS last_time,
        m.sender_id AS last_sender_id,
        m.is_read AS last_is_read,
        (
          SELECT COUNT(*)
          FROM chat_messages unread
          WHERE unread.sender_id = u.id
            AND unread.receiver_id = ?
            AND unread.is_read = 0
        ) AS unread_count
      FROM chat_users u
      JOIN chat_messages m ON m.id = (
        SELECT id FROM chat_messages
        WHERE (sender_id = ? AND receiver_id = u.id)
           OR (sender_id = u.id AND receiver_id = ?)
        ORDER BY id DESC
        LIMIT 1
      )
      WHERE u.id != ?
      ORDER BY m.id DESC
      `,
      [meId, meId, meId, meId]
    );

    const enriched = rows.map((r) => {
      const online = isUserOnline(r.partner_last_seen);
      const typing = isUserTypingTo(
        { typing_to: r.partner_typing_to, typing_at: r.partner_typing_at },
        myUsername
      );
      return {
        ...r,
        partner_online: online,
        partner_typing: typing,
        // Centang 2 bila lawan bicara online atau pesan sudah dibaca; centang 1 bila offline & belum dibaca
        last_receipt: online || Number(r.last_is_read) === 1 ? 2 : 1
      };
    });

    res.json({ ok: true, conversations: enriched, now: Date.now() });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/api/messages/:username', requireAuthApi, async (req, res) => {
  try {
    const targetUsername = (req.params.username || '').trim().toLowerCase();
    const partner = await getAsync(
      'SELECT id, username, last_seen, typing_to, typing_at FROM chat_users WHERE username = ?',
      [targetUsername]
    );
    if (!partner) {
      return res.status(404).json({ ok: false, error: 'User tidak ditemukan' });
    }

    const meId = req.currentUser.id;
    const afterId = parseInt(req.query.after || '0', 10) || 0;

    await runAsync(
      'UPDATE chat_messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND is_read = 0',
      [partner.id, meId]
    );

    let messages = [];
    if (afterId > 0) {
      messages = await allAsync(
        `SELECT id, sender_id, receiver_id, content, is_read, created_at
         FROM chat_messages
         WHERE ((sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?))
           AND id > ?
         ORDER BY id ASC`,
        [meId, partner.id, partner.id, meId, afterId]
      );
    } else {
      const latest = await allAsync(
        `SELECT id, sender_id, receiver_id, content, is_read, created_at
         FROM chat_messages
         WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
         ORDER BY id DESC
         LIMIT 100`,
        [meId, partner.id, partner.id, meId]
      );
      messages = latest.reverse();
    }

    // Ambil status centang terbaru untuk pesan yang dikirim user saat ini
    const sentStatuses = await allAsync(
      `SELECT id, is_read FROM chat_messages
       WHERE sender_id = ? AND receiver_id = ?
       ORDER BY id DESC LIMIT 60`,
      [meId, partner.id]
    );

    const partnerOnline = isUserOnline(partner.last_seen);
    const partnerTyping = isUserTypingTo(partner, req.currentUser.username);

    res.json({
      ok: true,
      partner: {
        id: partner.id,
        username: partner.username,
        online: partnerOnline,
        typing: partnerTyping
      },
      messages,
      sentStatuses
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/messages/send', requireAuthApi, async (req, res) => {
  try {
    const targetUsername = (req.body.to || '').trim().toLowerCase();
    const content = (req.body.content || '').toString().trim();

    if (!targetUsername || !content) {
      return res.status(400).json({ ok: false, error: 'Penerima dan isi pesan wajib diisi' });
    }
    if (content.length > 2000) {
      return res.status(400).json({ ok: false, error: 'Pesan maksimal 2000 karakter' });
    }

    const partner = await getAsync(
      'SELECT id, username, last_seen FROM chat_users WHERE username = ?',
      [targetUsername]
    );
    if (!partner) {
      return res.status(404).json({ ok: false, error: 'User tujuan tidak ditemukan' });
    }
    if (partner.id === req.currentUser.id) {
      return res.status(400).json({ ok: false, error: 'Tidak bisa mengirim pesan ke diri sendiri' });
    }

    // Hapus status mengetik saat pesan terkirim
    await runAsync('UPDATE chat_users SET typing_to = "", typing_at = 0 WHERE id = ?', [
      req.currentUser.id
    ]);

    const now = Date.now();
    const inserted = await runAsync(
      'INSERT INTO chat_messages (sender_id, receiver_id, content, is_read, created_at) VALUES (?, ?, ?, 0, ?)',
      [req.currentUser.id, partner.id, content, now]
    );

    const partnerOnline = isUserOnline(partner.last_seen);

    res.json({
      ok: true,
      message: {
        id: inserted.lastID,
        sender_id: req.currentUser.id,
        receiver_id: partner.id,
        content,
        is_read: 0,
        receipt: partnerOnline ? 2 : 1,
        created_at: now
      }
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

if (!process.env.VERCEL) {
  initDatabase()
    .then(() => {
      app.listen(PORT, () => {
        console.log(`ApexChat running on port ${PORT}`);
      });
    })
    .catch((err) => {
      console.error('Database init error:', err);
    });
}

module.exports = app;
