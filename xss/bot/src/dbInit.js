const sqlite3 = require('sqlite3').verbose();
const db = new sqlite3.Database('./app.db');

const secret_pass = "SUperDUdPDPDpDPSecretPasdp_!" // пароль не должен светиться по сути

db.serialize(() => {
  db.run("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password TEXT, image TEXT DEFAULT NULL)");

  db.get("SELECT * FROM users WHERE username = ?", ['admin'], (err, row) => {
      if (err) {
          console.error('Error checking for admin user:', err);
          return;
      }

      if (!row) {
          const stmt = db.prepare("INSERT INTO users (username, password, image) VALUES (?, ?, ?)");
          stmt.run('admin', secret_pass, null, function (err) {
              if (err) {
                  console.error('Error inserting admin user:', err);
              } else {
                  console.log(`Admin user added with password: ${secret_pass}`);
              }
          });
      } else {
          console.log('Admin user already exists.');
      }
  });
});
  
  db.on('open', () => {
    console.log('Database connected');
  });
  
  db.on('error', (err) => {
    console.error('Database error:', err);
  });

const checkUser = (username, callback) => {
  db.get("SELECT * FROM users WHERE username = ?", [username], (err, row) => {
    if (err) {
      return callback(err)
    }
    callback(null, row)
  });
};

const addUser = (username, password, image, callback) => {
  const stmt = db.prepare("INSERT INTO users (username, password, image) VALUES (?, ?, ?)");
  stmt.run(username, password, image, function(err) {
    if (err) {
      return callback(err);
    }
    callback(null);
  });
};

const updateUser = (username, password, image, callback) => {
  const stmt = db.prepare("UPDATE users SET password = ?, image = ? WHERE username = ?");
  stmt.run(password, image, username, function (err) {
    if (err) {
      return callback(err);
    }
    callback(null);
  });
};

module.exports = { checkUser, addUser, updateUser };
