const express = require('express');
const session = require('express-session');
const db = require('./db');
const app = express();

app.set('view engine', 'ejs');
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
  secret: 'securetrace_secret',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 5 * 60 * 1000 } // 5 min session timeout
}));

// Auth middleware
function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/');
  next();
}

// ── LOGIN ──────────────────────────────────────────
app.get('/', (req, res) => {
  if (req.session.user) return res.redirect('/dashboard');
  res.render('login', { error: null });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  db.query(
    'SELECT * FROM users WHERE username = ? AND password = ?',
    [username, password],
    (err, results) => {
      if (err || results.length === 0) {
        return res.render('login', { error: 'Invalid credentials' });
      }
      const user = results[0];
      req.session.user = user;
      db.query(
        'INSERT INTO audit_logs (action_type, table_name, record_id, old_value, new_value, performed_by, risk_level) VALUES (?, ?, ?, ?, ?, ?, ?)',
        ['LOGIN', 'users', user.id, null, `user=${user.username} | role=${user.role}`, user.id, 'LOW'],
        () => res.redirect('/dashboard')
      );
    }
  );
});

app.get('/logout', (req, res) => {
  const user = req.session.user;
  if (user) {
    db.query(
      'INSERT INTO audit_logs (action_type, table_name, record_id, old_value, new_value, performed_by, risk_level) VALUES (?, ?, ?, ?, ?, ?, ?)',
      ['LOGOUT', 'users', user.id, null, `user=${user.username}`, user.id, 'LOW'],
      () => { req.session.destroy(); res.redirect('/'); }
    );
  } else {
    req.session.destroy();
    res.redirect('/');
  }
});

// ── DASHBOARD ──────────────────────────────────────
app.get('/dashboard', requireLogin, (req, res) => {
  db.query('SELECT * FROM records WHERE is_active = 1', (err, records) => {
    db.query('SELECT * FROM records WHERE is_active = 0', (err2, inactive) => {
      db.query(
        'SELECT a.*, u.username FROM audit_logs a LEFT JOIN users u ON a.performed_by = u.id ORDER BY a.logged_at DESC LIMIT 50',
        (err3, logs) => {
          db.query('SELECT COUNT(*) AS cnt FROM records WHERE is_active = 1', (e1, activeCount) => {
            db.query('SELECT COUNT(*) AS cnt FROM records WHERE is_active = 0', (e2, inactiveCount) => {
              db.query('SELECT COUNT(*) AS cnt FROM audit_logs WHERE risk_level = "CRITICAL"', (e3, criticalCount) => {
                res.render('dashboard', {
                  user: req.session.user,
                  records: records || [],
                  inactive: inactive || [],
                  logs: logs || [],
                  activeCount: activeCount[0].cnt,
                  inactiveCount: inactiveCount[0].cnt,
                  criticalCount: criticalCount[0].cnt
                });
              });
            });
          });
        }
      );
    });
  });
});

// ── ADD RECORD ─────────────────────────────────────
app.post('/records/add', requireLogin, (req, res) => {
  const { title, amount, description } = req.body;
  db.query(
    'INSERT INTO records (title, amount, description, created_by) VALUES (?, ?, ?, ?)',
    [title, amount, description, req.session.user.id],
    () => res.redirect('/dashboard')
  );
});

// ── EDIT RECORD ────────────────────────────────────
app.post('/records/edit/:id', requireLogin, (req, res) => {
  const { title, amount, description } = req.body;
  db.query(
    'UPDATE records SET title = ?, amount = ?, description = ?, created_by = ? WHERE id = ?',
    [title, amount, description, req.session.user.id, req.params.id],
    () => res.redirect('/dashboard')
  );
});

// ── SOFT DELETE ────────────────────────────────────
app.post('/records/delete/:id', requireLogin, (req, res) => {
  db.query(
    'UPDATE records SET is_active = 0, created_by = ? WHERE id = ?',
    [req.session.user.id, req.params.id],
    () => res.redirect('/dashboard')
  );
});

// ── REFRESH LOGS (API) ─────────────────────────────
app.get('/logs/refresh', requireLogin, (req, res) => {
  db.query(
    'SELECT a.*, u.username FROM audit_logs a LEFT JOIN users u ON a.performed_by = u.id ORDER BY a.logged_at DESC LIMIT 50',
    (err, logs) => res.json(logs || [])
  );
});

app.listen(3000, () => {
  console.log('🔒 SecureTrace running at http://localhost:3000');
});
