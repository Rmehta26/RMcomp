// server.js
require('dotenv').config();
const express = require('express');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const session = require('express-session');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = path.join(__dirname, 'database.sqlite');

// --- Middleware ---
app.use(express.urlencoded({ extended: true })); // important for parsing form POST bodies
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: process.env.SESSION_SECRET || 'please-change-this',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 * 24 } // 1 day
}));

// --- Database setup ---
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) console.error("Failed to open DB:", err);
  else console.log("Connected to SQLite DB.");
});
db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      verified INTEGER DEFAULT 0,
      verify_token TEXT,
      reset_token TEXT,
      reset_expiry INTEGER
    )
  `);
});

// --- Email transporter ---
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: parseInt(process.env.SMTP_PORT || "587", 10),
  secure: (process.env.SMTP_SECURE === "true"),
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});
transporter.verify().then(() => {
  console.log("SMTP transporter ready");
}).catch(err => {
  console.warn("SMTP verify warning (it may still work):", err.message);
});

// --- Helpers ---
function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}
function sendVerificationEmail(email, token) {
  const verifyLink = `${process.env.APP_URL || `http://localhost:${PORT}`}/verify/${token}`;
  const mail = {
    from: process.env.FROM_EMAIL,
    to: email,
    subject: "Verify your email",
    html: `<p>Please verify your email by clicking <a href="${verifyLink}">this link</a>.</p>`
  };
  return transporter.sendMail(mail);
}
function sendResetEmail(email, token) {
  const resetLink = `${process.env.APP_URL || `http://localhost:${PORT}`}/reset/${token}`;
  const mail = {
    from: process.env.FROM_EMAIL,
    to: email,
    subject: "Password reset request",
    html: `<p>Reset your password by clicking <a href="${resetLink}">this link</a>. Link expires in 1 hour.</p>`
  };
  return transporter.sendMail(mail);
}

// --- Auth middleware ---
function requireAuth(req, res, next) {
  if (req.session && req.session.userId) return next();
  return res.redirect('/login');
}

// --- Routes: pages ---
app.get('/', (req, res) => res.redirect('/login'));
app.get('/signup', (req, res) => res.sendFile(path.join(__dirname, 'views/signup.html')));
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'views/login.html')));
app.get('/forgot', (req, res) => res.sendFile(path.join(__dirname, 'views/forgot.html')));
app.get('/financial', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'views/financial.html')));
app.get('/dashboard', requireAuth, (req, res) => res.sendFile(path.join(__dirname, 'views/dashboard.html')));

// --- Signup handler ---
app.post('/signup', async (req, res) => {
  try {
    const email = (req.body.email || '').toLowerCase().trim();
    const password = req.body.password;
    if (!email || !password) return res.status(400).send("Email & password required.");

    const hashed = await bcrypt.hash(password, 10);
    const verifyToken = generateToken();

    db.run(
      `INSERT INTO users (email, password, verify_token) VALUES (?, ?, ?)`,
      [email, hashed, verifyToken],
      function(err) {
        if (err) {
          if (err.code === 'SQLITE_CONSTRAINT') return res.status(400).send("Email already registered.");
          console.error(err);
          return res.status(500).send("Database error.");
        }

        sendVerificationEmail(email, verifyToken)
          .then(() => res.send("Signup successful — check your email for verification link."))
          .catch(err => {
            console.error("Error sending verification email:", err);
            // even if email fails, do not reveal too much.
            res.status(500).send("Signup created but failed to send verification email. Check server logs.");
          });
      }
    );
  } catch (err) {
    console.error(err);
    res.status(500).send("Server error.");
  }
});

// --- Verify email ---
app.get('/verify/:token', (req, res) => {
  const token = req.params.token;
  db.get(`SELECT id FROM users WHERE verify_token = ?`, [token], (err, user) => {
    if (err) { console.error(err); return res.status(500).send("DB error"); }
    if (!user) return res.send("Invalid or expired verification link.");

    db.run(`UPDATE users SET verified = 1, verify_token = NULL WHERE id = ?`, [user.id], (err2) => {
      if (err2) { console.error(err2); return res.status(500).send("DB error"); }
      res.send(`<p>Email verified! You can now <a href="/login">login</a>.</p>`);
    });
  });
});

// --- Login ---
app.post('/login', (req, res) => {
  const email = (req.body.email || '').toLowerCase().trim();
  const password = req.body.password;
  if (!email || !password) return res.status(400).send("Email & password required.");

  db.get(`SELECT * FROM users WHERE email = ?`, [email], async (err, user) => {
    if (err) { console.error(err); return res.status(500).send("DB error"); }
    if (!user) return res.status(400).send("No such user.");

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).send("Incorrect password.");
    if (!user.verified) return res.status(403).send("Please verify your email first.");

    req.session.userId = user.id;
    req.session.email = user.email;
    res.redirect('/financial');
  });
});

// --- Logout ---
app.post('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login'));
});

// --- Forgot password ---
app.post('/forgot', (req, res) => {
  const email = (req.body.email || '').toLowerCase().trim();
  if (!email) return res.status(400).send("Email required.");

  db.get(`SELECT id FROM users WHERE email = ?`, [email], (err, user) => {
    if (err) { console.error(err); return res.status(500).send("DB error"); }
    if (!user) return res.send("If the email exists, a reset link has been sent."); // don't reveal

    const token = generateToken();
    const expiry = Date.now() + (60 * 60 * 1000); // 1 hour

    db.run(`UPDATE users SET reset_token = ?, reset_expiry = ? WHERE id = ?`, [token, expiry, user.id], (err2) => {
      if (err2) { console.error(err2); return res.status(500).send("DB error"); }

      sendResetEmail(email, token)
        .then(() => res.send("If the email exists, a reset link has been sent."))
        .catch(err => {
          console.error("Error sending reset email:", err);
          res.status(500).send("Failed to send reset email.");
        });
    });
  });
});

// --- Reset page (GET serves form) ---
app.get('/reset/:token', (req, res) => {
  const token = req.params.token;
  db.get(`SELECT id, reset_expiry FROM users WHERE reset_token = ?`, [token], (err, user) => {
    if (err) { console.error(err); return res.status(500).send("DB error"); }
    if (!user || !user.reset_expiry || user.reset_expiry < Date.now()) {
      return res.send("Invalid or expired reset link.");
    }
    res.sendFile(path.join(__dirname, 'views/reset.html'));
  });
});

// --- Reset handler ---
app.post('/reset/:token', async (req, res) => {
  const token = req.params.token;
  const newPassword = req.body.password;
  if (!newPassword) return res.status(400).send("Password required.");

  db.get(`SELECT id, reset_expiry FROM users WHERE reset_token = ?`, [token], async (err, user) => {
    if (err) { console.error(err); return res.status(500).send("DB error"); }
    if (!user || !user.reset_expiry || user.reset_expiry < Date.now()) {
      return res.send("Invalid or expired reset link.");
    }

    const hashed = await bcrypt.hash(newPassword, 10);
    db.run(`UPDATE users SET password = ?, reset_token = NULL, reset_expiry = NULL WHERE id = ?`, [hashed, user.id], (err2) => {
      if (err2) { console.error(err2); return res.status(500).send("DB error"); }
      res.send(`<p>Password updated! You can now <a href="/login">login</a>.</p>`);
    });
  });
});

// --- Start server ---
app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
