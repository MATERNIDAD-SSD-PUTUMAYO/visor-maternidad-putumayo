require('dotenv').config();
const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const multer = require('multer');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());

const db = new sqlite3.Database('data.db');
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, password TEXT, role TEXT DEFAULT 'admin')`);
  db.run(`CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY AUTOINCREMENT, originalname TEXT, filename TEXT, category TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
});

const JWT_SECRET = process.env.JWT_SECRET || 'una_clave_segura';

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  db.get('SELECT * FROM users WHERE email = ?', [email], (err, user) => {
    if (err || !user) return res.status(400).json({ error: 'Usuario o contraseña inválidos' });
    const stored = user.password || '';
    if (stored.startsWith('PLAIN:')) {
      const plain = stored.slice(6);
      if (plain !== password) return res.status(400).json({ error: 'Usuario o contraseña inválidos' });
    } else {
      const ok = bcrypt.compareSync(password, stored);
      if (!ok) return res.status(400).json({ error: 'Usuario o contraseña inválidos' });
    }
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '12h' });
    res.json({ token });
  });
});

function auth(req,res,next){
  const authHeader = req.headers['authorization'];
  if(!authHeader) return res.status(401).json({error:'Falta token'});
  const token = authHeader.split(' ')[1];
  try {
    const data = jwt.verify(token, JWT_SECRET);
    req.user = data; next();
  } catch(e){
    return res.status(401).json({error:'Token inválido'});
  }
}

const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

// configure multer
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    const cat = req.body.category || 'general';
    const dir = path.join(UPLOAD_DIR, cat);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: function (req, file, cb) {
    cb(null, Date.now() + '-' + file.originalname);
  }
});
const upload = multer({ storage });

app.post('/api/files/upload', auth, upload.single('file'), (req,res) => {
  const category = req.body.category || 'general';
  db.run('INSERT INTO files (originalname, filename, category) VALUES (?, ?, ?)', [req.file.originalname, req.file.filename, category], function(err){
    if(err) return res.status(500).json({error:'DB error'});
    res.json({ id: this.lastID });
  });
});

app.get('/api/files', auth, (req,res) => {
  db.all('SELECT * FROM files ORDER BY created_at DESC', [], (err, rows) => {
    res.json(rows);
  });
});

app.get('/api/files/:id/download', auth, (req,res) => {
  db.get('SELECT * FROM files WHERE id = ?', [req.params.id], (err,row) => {
    if(err || !row) return res.status(404).json({error:'No encontrado'});
    const filepath = path.join(UPLOAD_DIR, row.category, row.filename);
    res.download(filepath, row.originalname);
  });
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, ()=> console.log('Servidor listo en', PORT));
