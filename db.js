const mysql = require('mysql2');

const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: 'admin@r',  // leave blank if you didn't set a password
  database: 'securetrace'
});

db.connect((err) => {
  if (err) {
    console.error('DB Connection Failed:', err.message);
    process.exit(1);
  }
  console.log('✅ MySQL Connected');
});

module.exports = db;
