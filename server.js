require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const { createClient } = require('@libsql/client');

const app = express();
const PORT = process.env.SERVER_PORT || process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'apexchat-liquid-glass-secret-2026';

const TURSO_DATABASE_URL = process.env.TURSO_DATABASE_URL || 'libsql://dbplayer-alzzhosting.aws-ap-southeast-1.turso.io';
const TURSO_AUTH_TOKEN = process.env.TURSO_AUTH_TOKEN || 'eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJhIjoicnciLCJpYXQiOjE3OTYyMTQ5MzgsImlkIjoiMDFhMjM2YzAtMTYwMS03NDg5LWIxNTgtNGQ5ODkxMzA3NWY2Iiwia2lkIjoiZkdZRVE1NVlZWUhYN25TUDVhZUdmMlVfN3ZVY2JiZFJaWVVxYU5rQXpDOCIsInJpZCI6ImZjMDljZTYwLTQ4ZWYtNDY1Ny1iZWY2LWYzNGEzZTU2Yzg4OSJ9.QffxrWoGi_o3R3q3qBKXRSP41uEbzNhZLGfPxSDGC6dfvq6p-tpeiDh1mRDnox71UJyhQsfKfyVfURVMWqA9AA';

// ─── Turso Client ────────────────────────────────────────────────────────────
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

let dbInitialized = false;
async function initDatabase() {
  if (dbInitialized) return;
  await client.execute(`
    CREATE TABLE IF NOT EXISTS chat_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      last_seen INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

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
    CREATE INDEX IF NOT EXISTS idx_chat_pair ON chat_messages (sender_id, receiver_id, id)
  `);
  dbInitialized = true;
}

// ─── Middleware ──────────────────────────────────────────────────────────────
app.set('trust proxy', 1);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 14 * 24 * 60 * 60 * 1000
    }
  })
);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(async (req, res, next) => {
  try {
    await initDatabase();
    req.currentUser = null;
    if (req.session && req.session.chatUserId) {
      const user = await getAsync(
        'SELECT id, username, last_seen FROM chat_users WHERE id = ?',
        [req.session.chatUserId]
      );
      if (user) {
        req.currentUser = user;
        const now = Date.now();
        if (now - Number(user.last_seen || 0) > 15000) {
          await runAsync('UPDATE chat_users SET last_seen = ? WHERE id = ?', [now, user.id]);
        }
      }
    }
    next();
  } catch (err) {
    next(err);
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
  res.render('index', {
    user: req.currentUser,
    error: req.query.error || null,
    success: req.query.success || null
  });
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

    req.session.chatUserId = inserted.lastID;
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

    await runAsync('UPDATE chat_users SET last_seen = ? WHERE id = ?', [Date.now(), user.id]);
    req.session.chatUserId = user.id;
    return res.redirect('/');
  } catch (err) {
    return res.redirect('/?error=' + encodeURIComponent('Gagal login: ' + err.message));
  }
});

app.post('/auth/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/');
  });
});

// ─── Chat API Routes ─────────────────────────────────────────────────────────

// 1. Cari user berdasarkan username
app.get('/api/users/search', requireAuthApi, async (req, res) => {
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
});

// 2. Ambil daftar riwayat obrolan (sidebar seperti WhatsApp)
app.get('/api/conversations', requireAuthApi, async (req, res) => {
  const meId = req.currentUser.id;
  const rows = await allAsync(
    `
    SELECT
      u.id AS partner_id,
      u.username AS partner_username,
      u.last_seen AS partner_last_seen,
      m.content AS last_message,
      m.created_at AS last_time,
      m.sender_id AS last_sender_id,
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

  res.json({ ok: true, conversations: rows, now: Date.now() });
});

// 3. Ambil pesan dengan user tertentu
app.get('/api/messages/:username', requireAuthApi, async (req, res) => {
  const targetUsername = (req.params.username || '').trim().toLowerCase();
  const partner = await getAsync(
    'SELECT id, username, last_seen FROM chat_users WHERE username = ?',
    [targetUsername]
  );
  if (!partner) {
    return res.status(404).json({ ok: false, error: 'User tidak ditemukan' });
  }

  const meId = req.currentUser.id;
  const afterId = parseInt(req.query.after || '0', 10) || 0;

  // Tandai pesan dari lawan bicara sebagai sudah dibaca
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

  res.json({
    ok: true,
    partner: {
      id: partner.id,
      username: partner.username,
      online: Date.now() - Number(partner.last_seen || 0) < 35000
    },
    messages
  });
});

// 4. Kirim pesan
app.post('/api/messages/send', requireAuthApi, async (req, res) => {
  const targetUsername = (req.body.to || '').trim().toLowerCase();
  const content = (req.body.content || '').toString().trim();

  if (!targetUsername || !content) {
    return res.status(400).json({ ok: false, error: 'Penerima dan isi pesan wajib diisi' });
  }
  if (content.length > 2000) {
    return res.status(400).json({ ok: false, error: 'Pesan maksimal 2000 karakter' });
  }

  const partner = await getAsync('SELECT id, username FROM chat_users WHERE username = ?', [targetUsername]);
  if (!partner) {
    return res.status(404).json({ ok: false, error: 'User tujuan tidak ditemukan' });
  }
  if (partner.id === req.currentUser.id) {
    return res.status(400).json({ ok: false, error: 'Tidak bisa mengirim pesan ke diri sendiri' });
  }

  const now = Date.now();
  const inserted = await runAsync(
    'INSERT INTO chat_messages (sender_id, receiver_id, content, is_read, created_at) VALUES (?, ?, ?, 0, ?)',
    [req.currentUser.id, partner.id, content, now]
  );

  res.json({
    ok: true,
    message: {
      id: inserted.lastID,
      sender_id: req.currentUser.id,
      receiver_id: partner.id,
      content,
      is_read: 0,
      created_at: now
    }
  });
});

initDatabase()
  .then(() => {
    if (!process.env.VERCEL) {
      app.listen(PORT, () => {
        console.log(`ApexChat running on port ${PORT}`);
      });
    }
  })
  .catch((err) => {
    console.error('Database init error:', err);
  });

module.exports = app;
