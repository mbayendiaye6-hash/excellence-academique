'use strict';
const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');

const PROD = process.env.NODE_ENV === 'production' || !!process.env.RENDER;
const DB_URL = process.env.DATABASE_URL;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SECRET = process.env.SESSION_SECRET;
if (!DB_URL || !ADMIN_PASSWORD || !SECRET) {
  console.error('Variables manquantes : DATABASE_URL, ADMIN_PASSWORD, SESSION_SECRET');
  process.exit(1);
}
const pool = new Pool({
  connectionString: DB_URL,
  ssl: /localhost|127\.0\.0\.1/.test(DB_URL) ? false : { rejectUnauthorized: false },
});

const STATUTS = ['En attente', 'Acceptée', 'Refusée', 'Paiement en attente', 'Inscription confirmée', 'Formation terminée'];
const NIVEAUX = ['Débutant', 'Intermédiaire', 'Perfectionnement'];
const MODALITES = ['En ligne', 'À domicile'];
const FORMATIONS = ['Initiation à l’informatique', 'Utilisation de Windows', 'Gestion des fichiers et dossiers', 'Utilisation d’Internet', 'Messagerie électronique', 'Sécurité informatique de base', 'Microsoft Word', 'Microsoft Excel', 'Microsoft PowerPoint', 'Microsoft Office', 'Initiation à la bureautique', 'Canva', 'Présentations professionnelles', 'Documents numériques', 'Outils de collaboration en ligne', 'Algorithmique', 'Langage C', 'HTML et CSS', 'JavaScript', 'PHP', 'Bases de données et SQL', 'Java', 'Développement web'];

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  if (PROD) res.setHeader('Strict-Transport-Security', 'max-age=15552000');
  next();
});
app.use(express.json({ limit: '50kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// --- limitation simple de débit (mémoire) ---
const hits = new Map();
function limit(name, max, windowMs) {
  return (req, res, next) => {
    const k = name + ':' + req.ip, now = Date.now();
    const arr = (hits.get(k) || []).filter(t => now - t < windowMs);
    if (arr.length >= max) return res.status(429).json({ error: 'Trop de tentatives, réessayez plus tard.' });
    arr.push(now); hits.set(k, arr); next();
  };
}
setInterval(() => { const now = Date.now(); for (const [k, a] of hits) if (!a.some(t => now - t < 3600e3)) hits.delete(k); }, 600e3).unref();

// --- jeton admin signé ---
const b64 = s => Buffer.from(s).toString('base64url');
const mac = d => crypto.createHmac('sha256', SECRET).update(d).digest('base64url');
function sign() { const p = b64(JSON.stringify({ r: 'admin', exp: Date.now() + 12 * 3600e3 })); return p + '.' + mac(p); }
function verify(t) {
  if (typeof t !== 'string') return false;
  const [p, s] = t.split('.');
  if (!p || !s) return false;
  const a = Buffer.from(mac(p)), b = Buffer.from(s);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try { return JSON.parse(Buffer.from(p, 'base64url').toString()).exp > Date.now(); } catch { return false; }
}
function auth(req, res, next) {
  const h = req.headers.authorization || '';
  if (h.startsWith('Bearer ') && verify(h.slice(7))) return next();
  res.status(401).json({ error: 'Non autorisé' });
}
const sha = s => crypto.createHash('sha256').update(String(s)).digest();

// --- base de données ---
async function init() {
  await pool.query(`CREATE TABLE IF NOT EXISTS inscriptions (
    id SERIAL PRIMARY KEY, dossier TEXT UNIQUE NOT NULL,
    nom TEXT NOT NULL, prenom TEXT NOT NULL, telephone TEXT NOT NULL, email TEXT,
    ville TEXT, formation TEXT NOT NULL, niveau TEXT NOT NULL, modalite TEXT NOT NULL,
    disponibilites TEXT, objectifs TEXT, experience TEXT,
    statut TEXT NOT NULL DEFAULT 'En attente',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
}
const clean = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n);
function newDossier() {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let s = '';
  for (const b of crypto.randomBytes(5)) s += A[b % A.length];
  return 'EA-' + new Date().getFullYear() + '-' + s;
}

// --- API publique ---
app.get('/healthz', (_q, r) => r.send('ok'));
app.post('/api/inscriptions', limit('ins', 10, 3600e3), async (req, res) => {
  const b = req.body || {};
  const d = {
    nom: clean(b.nom, 80), prenom: clean(b.prenom, 80), telephone: clean(b.telephone, 30), email: clean(b.email, 120),
    ville: clean(b.ville, 80), formation: clean(b.formation, 120), niveau: clean(b.niveau, 30), modalite: clean(b.modalite, 30),
    disponibilites: clean(b.disponibilites, 300), objectifs: clean(b.objectifs, 600), experience: clean(b.experience, 300),
  };
  const err = [];
  if (d.nom.length < 2) err.push('nom'); if (d.prenom.length < 2) err.push('prenom');
  if (d.telephone.replace(/\D/g, '').length < 8) err.push('telephone');
  if (d.email && !/^\S+@\S+\.\S+$/.test(d.email)) err.push('email');
  if (!FORMATIONS.includes(d.formation)) err.push('formation');
  if (!NIVEAUX.includes(d.niveau)) err.push('niveau');
  if (!MODALITES.includes(d.modalite)) err.push('modalite');
  if (err.length) return res.status(400).json({ error: 'Champs invalides', champs: err });
  try {
    for (let i = 0; i < 5; i++) {
      const dossier = newDossier();
      try {
        await pool.query(`INSERT INTO inscriptions (dossier,nom,prenom,telephone,email,ville,formation,niveau,modalite,disponibilites,objectifs,experience)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
          [dossier, d.nom, d.prenom, d.telephone, d.email || null, d.ville || null, d.formation, d.niveau, d.modalite, d.disponibilites || null, d.objectifs || null, d.experience || null]);
        return res.status(201).json({ dossier, statut: 'En attente' });
      } catch (e) { if (e.code !== '23505') throw e; }
    }
    throw new Error('dossier');
  } catch (e) { console.error(e.message); res.status(500).json({ error: 'Erreur serveur' }); }
});

// --- API admin ---
app.post('/api/admin/login', limit('login', 8, 15 * 60e3), (req, res) => {
  const ok = crypto.timingSafeEqual(sha(req.body && req.body.password), sha(ADMIN_PASSWORD));
  if (!ok) return res.status(401).json({ error: 'Mot de passe incorrect' });
  res.json({ token: sign() });
});
app.get('/api/admin/inscriptions', auth, async (req, res) => {
  try {
    const q = STATUTS.includes(req.query.statut)
      ? await pool.query('SELECT * FROM inscriptions WHERE statut=$1 ORDER BY created_at DESC LIMIT 1000', [req.query.statut])
      : await pool.query('SELECT * FROM inscriptions ORDER BY created_at DESC LIMIT 1000');
    res.json({ statuts: STATUTS, rows: q.rows });
  } catch (e) { console.error(e.message); res.status(500).json({ error: 'Erreur serveur' }); }
});
app.patch('/api/admin/inscriptions/:id', auth, async (req, res) => {
  const id = parseInt(req.params.id, 10), s = req.body && req.body.statut;
  if (!Number.isInteger(id) || !STATUTS.includes(s)) return res.status(400).json({ error: 'Requête invalide' });
  try {
    const q = await pool.query('UPDATE inscriptions SET statut=$1, updated_at=now() WHERE id=$2 RETURNING id', [s, id]);
    if (!q.rowCount) return res.status(404).json({ error: 'Introuvable' });
    console.log('ADMIN statut', id, '->', s);
    res.json({ ok: true });
  } catch (e) { console.error(e.message); res.status(500).json({ error: 'Erreur serveur' }); }
});
app.get('/api/admin/export.csv', auth, async (_req, res) => {
  try {
    const { rows } = await pool.query('SELECT * FROM inscriptions ORDER BY created_at DESC');
    const cols = ['dossier', 'created_at', 'statut', 'nom', 'prenom', 'telephone', 'email', 'ville', 'formation', 'niveau', 'modalite', 'disponibilites', 'objectifs', 'experience'];
    const esc = v => { let s = v == null ? '' : (v instanceof Date ? v.toISOString() : String(v)); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="inscriptions.csv"');
    res.send('\ufeff' + cols.join(',') + '\n' + rows.map(r => cols.map(c => esc(r[c])).join(',')).join('\n'));
  } catch (e) { console.error(e.message); res.status(500).json({ error: 'Erreur serveur' }); }
});

const PORT = process.env.PORT || 3000;
init().then(() => app.listen(PORT, () => console.log('Excellence Académique prêt sur le port ' + PORT)))
  .catch(e => { console.error('Init BDD échouée :', e.message); process.exit(1); });
