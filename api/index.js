// backend/api/index.js
// Runs locally with:  npm run dev   (needs a .env file with MONGODB_URI)
// Runs on Vercel as a serverless function (set the same values as environment variables).
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const archiver = require('archiver');
const { MongoClient, ObjectId } = require('mongodb');

const SECRET = process.env.JWT_SECRET || 'change-this-to-a-long-random-string';

// ---------- Database: one connection, reused between requests ----------
let dbPromise = null;
function getDb() {
  if (!dbPromise) {
    dbPromise = (async () => {
      const client = await new MongoClient(process.env.MONGODB_URI).connect();
      const db = client.db('hotel');
      await db.collection('users').createIndex({ username: 1 }, { unique: true });
      await db.collection('entries').createIndex({ work_date: 1 });
      await db.collection('photos').createIndex({ entry_id: 1 });
      // First run: create the admin account. Set ADMIN_PASSWORD in your environment before deploying.
      if (!(await db.collection('users').findOne({ role: 'admin' }))) {
        await db.collection('users').insertOne({
          name: 'Administrator', username: 'admin', role: 'admin',
          password: bcrypt.hashSync(process.env.ADMIN_PASSWORD || 'admin123', 10),
        });
      }
      return db;
    })().catch(err => { dbPromise = null; throw err; });
  }
  return dbPromise;
}

// ---------- Helpers ----------
const oid = s => (ObjectId.isValid(s) ? new ObjectId(s) : null);
const clean = s => String(s).replace(/[\\/:*?"<>|]/g, '_');

const shapeEntry = (r, photos) => ({
  id: String(r._id), user_id: String(r.user_id), work_date: r.work_date, room_number: r.room_number,
  time_in: r.time_in || '', time_out: r.time_out || '', status: r.status || '',
  linen: r.linen || {}, remarks: r.remarks || '', photos,
});

// Returns { entryId: [photoId, ...] } for a list of entries
async function photoIdsByEntry(db, entryIds) {
  const found = await db.collection('photos')
    .find({ entry_id: { $in: entryIds } }, { projection: { entry_id: 1 } }).sort({ _id: 1 }).toArray();
  const map = {};
  for (const p of found) (map[String(p.entry_id)] = map[String(p.entry_id)] || []).push(String(p._id));
  return map;
}

// ---------- App and middleware ----------
const app = express();
app.use(cors());
app.use(express.json({ limit: '5mb' })); // photos arrive as base64 text, one at a time

function requireLogin(req, res, next) {
  try {
    // The app sends a header. Photo and export links opened in a browser send ?token= instead.
    const token = (req.headers.authorization || '').replace('Bearer ', '') || req.query.token;
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Please log in again' });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admins only' });
  next();
}

// ---------- Login ----------
app.post('/api/login', async (req, res) => {
  const db = await getDb();
  const { username = '', password = '' } = req.body;
  const u = await db.collection('users').findOne({ username });
  if (!u || !bcrypt.compareSync(password, u.password)) {
    return res.status(401).json({ error: 'Wrong username or password' });
  }
  const user = { id: String(u._id), name: u.name, role: u.role };
  res.json({ token: jwt.sign(user, SECRET, { expiresIn: '12h' }), user });
});

// ---------- Passwords ----------
app.put('/api/me/password', requireLogin, async (req, res) => {
  const db = await getDb();
  const { currentPassword = '', newPassword = '' } = req.body;
  const me = await db.collection('users').findOne({ _id: oid(req.user.id) });
  if (!me || !bcrypt.compareSync(currentPassword, me.password)) {
    return res.status(400).json({ error: 'Current password is wrong' });
  }
  if (newPassword.length < 6) return res.status(400).json({ error: 'New password needs at least 6 characters' });
  await db.collection('users').updateOne({ _id: me._id }, { $set: { password: bcrypt.hashSync(newPassword, 10) } });
  res.json({ ok: true });
});

app.put('/api/users/:id/password', requireLogin, requireAdmin, async (req, res) => {
  const db = await getDb();
  const { password = '' } = req.body;
  if (password.length < 6) return res.status(400).json({ error: 'Password needs at least 6 characters' });
  const r = await db.collection('users').updateOne(
    { _id: oid(req.params.id), role: 'cleaner' },
    { $set: { password: bcrypt.hashSync(password, 10) } },
  );
  if (!r.matchedCount) return res.status(404).json({ error: 'Cleaner not found' });
  res.json({ ok: true });
});

// ---------- Cleaner accounts (admin only) ----------
app.get('/api/users', requireLogin, requireAdmin, async (req, res) => {
  const db = await getDb();
  const list = await db.collection('users').find({ role: 'cleaner' }).sort({ name: 1 }).toArray();
  res.json(list.map(u => ({ id: String(u._id), name: u.name, username: u.username })));
});

app.post('/api/users', requireLogin, requireAdmin, async (req, res) => {
  const db = await getDb();
  const { name, username, password } = req.body;
  if (!name || !username || !password) return res.status(400).json({ error: 'Fill in name, username and password' });
  if (password.length < 6) return res.status(400).json({ error: 'Password needs at least 6 characters' });
  try {
    const r = await db.collection('users').insertOne({
      name: name.trim(), username: username.trim(), role: 'cleaner',
      password: bcrypt.hashSync(password, 10),
    });
    res.json({ id: String(r.insertedId), name, username });
  } catch (err) {
    if (err.code === 11000) return res.status(400).json({ error: 'That username is already taken' });
    throw err;
  }
});

// Deleting a cleaner also deletes their room entries and photos
app.delete('/api/users/:id', requireLogin, requireAdmin, async (req, res) => {
  const db = await getDb();
  const _id = oid(req.params.id);
  const cleaner = _id ? await db.collection('users').findOne({ _id, role: 'cleaner' }) : null;
  if (!cleaner) return res.status(404).json({ error: 'Cleaner not found' });
  const entryIds = (await db.collection('entries').find({ user_id: _id }, { projection: { _id: 1 } }).toArray())
    .map(e => e._id);
  await db.collection('photos').deleteMany({ entry_id: { $in: entryIds } });
  await db.collection('entries').deleteMany({ user_id: _id });
  await db.collection('users').deleteOne({ _id });
  res.json({ ok: true });
});

// ---------- Room entries ----------
// Cleaners only see their own rooms. Admin sees everyone, or one cleaner with ?userId=
app.get('/api/entries', requireLogin, async (req, res) => {
  const db = await getDb();
  const query = { work_date: req.query.date || '' };
  if (req.user.role === 'admin') {
    if (req.query.userId) query.user_id = oid(req.query.userId);
  } else {
    query.user_id = oid(req.user.id);
  }
  const rows = await db.collection('entries').find(query).sort({ time_in: 1, room_number: 1 }).toArray();
  const photos = await photoIdsByEntry(db, rows.map(r => r._id));
  res.json(rows.map(r => shapeEntry(r, photos[String(r._id)] || [])));
});

app.post('/api/entries', requireLogin, async (req, res) => {
  if (req.user.role !== 'cleaner') return res.status(403).json({ error: 'Only cleaners fill in worksheets' });
  const db = await getDb();
  const { work_date, room_number, time_in, time_out, status, linen, remarks } = req.body;
  if (!work_date || !room_number) return res.status(400).json({ error: 'Room number is required' });
  const r = await db.collection('entries').insertOne({
    user_id: oid(req.user.id), work_date, room_number,
    time_in: time_in || '', time_out: time_out || '', status: status || '',
    linen: linen || {}, remarks: remarks || '',
  });
  res.json({ id: String(r.insertedId) });
});

app.put('/api/entries/:id', requireLogin, async (req, res) => {
  const db = await getDb();
  const { room_number, time_in, time_out, status, linen, remarks } = req.body;
  if (!room_number) return res.status(400).json({ error: 'Room number is required' });
  const r = await db.collection('entries').updateOne(
    { _id: oid(req.params.id), user_id: oid(req.user.id) },
    { $set: { room_number, time_in: time_in || '', time_out: time_out || '', status: status || '', linen: linen || {}, remarks: remarks || '' } },
  );
  if (!r.matchedCount) return res.status(404).json({ error: 'Room entry not found' });
  res.json({ ok: true });
});

// Deleting a room also deletes its photos
app.delete('/api/entries/:id', requireLogin, async (req, res) => {
  const db = await getDb();
  const row = await db.collection('entries').findOne(
    { _id: oid(req.params.id), user_id: oid(req.user.id) }, { projection: { _id: 1 } });
  if (!row) return res.status(404).json({ error: 'Room entry not found' });
  await db.collection('photos').deleteMany({ entry_id: row._id });
  await db.collection('entries').deleteOne({ _id: row._id });
  res.json({ ok: true });
});

// ---------- Room photos (stored in MongoDB as base64 text) ----------
app.post('/api/entries/:id/photos', requireLogin, async (req, res) => {
  const db = await getDb();
  const entry = await db.collection('entries').findOne(
    { _id: oid(req.params.id), user_id: oid(req.user.id) }, { projection: { _id: 1 } });
  if (!entry) return res.status(404).json({ error: 'Room entry not found' });
  if (!req.body.data) return res.status(400).json({ error: 'No photo received' });
  await db.collection('photos').insertOne({
    entry_id: entry._id,
    mime: req.body.mime === 'image/png' ? 'image/png' : 'image/jpeg',
    data: req.body.data,
    created_at: new Date(),
  });
  res.json({ ok: true });
});

// Photo file. Admin can open any cleaner's photo. A cleaner can open only their own.
app.get('/api/photos/:id/file', requireLogin, async (req, res) => {
  const db = await getDb();
  const photo = await db.collection('photos').findOne({ _id: oid(req.params.id) });
  const entry = photo && await db.collection('entries').findOne({ _id: photo.entry_id }, { projection: { user_id: 1 } });
  if (!photo || !entry || (req.user.role !== 'admin' && String(entry.user_id) !== req.user.id)) {
    return res.status(404).json({ error: 'Photo not found' });
  }
  res.type(photo.mime).send(Buffer.from(photo.data, 'base64'));
});

// Admin downloads a ZIP of one day's photos (optionally one cleaner). Folders: cleaner, then room.
app.get('/api/export/photos', requireLogin, requireAdmin, async (req, res) => {
  const db = await getDb();
  const date = req.query.date || '';
  const query = { work_date: date };
  if (req.query.userId) query.user_id = oid(req.query.userId);

  const rooms = await db.collection('entries').find(query).sort({ room_number: 1 }).toArray();
  const users = await db.collection('users')
    .find({ _id: { $in: rooms.map(r => r.user_id) } }, { projection: { name: 1 } }).toArray();
  const names = Object.fromEntries(users.map(u => [String(u._id), u.name]));
  const roomById = Object.fromEntries(rooms.map(r => [String(r._id), r]));
  const photos = await db.collection('photos')
    .find({ entry_id: { $in: rooms.map(r => r._id) } }).sort({ _id: 1 }).toArray();

  res.attachment(`room-photos-${date}.zip`);
  const zip = archiver('zip');
  zip.on('error', err => res.end(err.message));
  zip.pipe(res);
  for (const p of photos) {
    const room = roomById[String(p.entry_id)];
    const ext = p.mime === 'image/png' ? 'png' : 'jpg';
    const cleaner = clean(names[String(room.user_id)] || 'Unknown');
    zip.append(Buffer.from(p.data, 'base64'), {
      name: `${cleaner}/Room ${clean(room.room_number)} - photo ${String(p._id).slice(-6)}.${ext}`,
    });
  }
  await zip.finalize();
});

// Any error becomes a short message the app can show
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Something went wrong on the server. Try again.' });
});

// Vercel imports this app. Running the file directly starts a local server for testing.
module.exports = app;
if (require.main === module) {
  app.listen(4000, '0.0.0.0', () => console.log('Hotel API running on http://localhost:4000'));
}
